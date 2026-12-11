'use strict';

// Split whole instance methods while retaining the original module closures.
const {parse} = require('acorn');
const {randomInt, createHash} = require('node:crypto');
const {obfuscate} = require('javascript-obfuscator');
const {minify_sync: minify} = require('terser');
const {renameBindings, bindingPattern} = require('./rename_captcha');

function expression(statement) {
    return statement.type === 'ExpressionStatement' ? statement.expression : null;
}

function members(node) {
    if (node.type === 'Identifier') return [node.name];
    if (node.type !== 'MemberExpression' || node.computed) return [];
    return [...members(node.object), node.property.name];
}

function splitModule(name, source) {
    const ast = parse(source, {ecmaVersion: 'latest'});
    const root = expression(ast.body[0]);
    const call = root?.type === 'UnaryExpression' ? root.argument : root;
    if (ast.body.length !== 1 || call?.type !== 'CallExpression' || call.callee.type !== 'FunctionExpression') {
        throw new Error('Unexpected CAPTCHA module wrapper: ' + name);
    }
    const body = call.callee.body.body;
    const registrations = body.map(expression).filter(node => {
        if (node?.type !== 'AssignmentExpression') return false;
        const path = members(node.left);
        return path.length === 3 && path[1] === 'parts' && path[2] === name;
    });
    const methods = registrations[0]?.right.properties?.filter(prop => prop.key.name === 'methods');
    if (registrations.length !== 1 || methods?.length !== 1 || methods[0].value.type !== 'ObjectExpression') {
        throw new Error('Unexpected CAPTCHA methods registration: ' + name);
    }
    const object = methods[0].value;
    const extracted = object.properties.map(prop => {
        if (!prop.method || prop.computed || prop.kind !== 'init' || prop.key.type !== 'Identifier') {
            throw new Error('Unsupported CAPTCHA method syntax: ' + name);
        }
        const fn = prop.value;
        if (fn.generator) throw new Error('Generator methods require explicit support');
        const firstOptional = fn.params.findIndex(param =>
            param.type === 'AssignmentPattern' || param.type === 'RestElement');
        return {
            module: name,
            name: prop.key.name,
            source: source.slice(prop.start, prop.end),
            keyStart: prop.key.start - prop.start,
            keyEnd: prop.key.end - prop.start,
            arity: firstOptional < 0 ? fn.params.length : firstOptional
        };
    });
    return {shell: [source.slice(0, object.start), source.slice(object.end)], extracted};
}

const directForms = [
    ({source}) => source,
    ({source, keyStart, keyEnd}, key) => source.slice(0, keyStart) + key + source.slice(keyEnd),
    ({source}) => '...{' + source + '}'
];

const invocationForms = [
    'impl.call(this, ...arguments)',
    'impl.apply(this, arguments)',
    'Reflect.apply(impl, this, arguments)',
    'Function.prototype.call.call(impl, this, ...arguments)',
    'Function.prototype.apply.call(impl, this, arguments)'
];

const registrationForms = [
    (key, object, original) => `${key}: (impl => (${object})${key})(${original})`,
    (key, object, original) => `${key}: (function (impl) { return (${object})${key}; })(${original})`,
    (_key, object, original) => `...(impl => (${object}))(${original})`
];

const METHOD_FORM_COUNT = directForms.length + registrationForms.length * invocationForms.length;

function renderMethod(method, form) {
    const key = '[' + JSON.stringify(method.name) + ']';
    if (form < directForms.length) return directForms[form](method, key);
    const adapter = form - directForms.length;
    const invocation = invocationForms[adapter % invocationForms.length];
    const register = registrationForms[Math.floor(adapter / invocationForms.length)];
    const parameters = Array.from({length: method.arity}, (_, index) => 'arg' + index).join(', ');
    // Evaluate the original method outside the adapter's scope. Return its
    // result directly, preserving exceptions and the original async Promise.
    const object = `{${key}(${parameters}) { return ${invocation}; }}`;
    const original = '({' + method.source + '})' + key;
    return register(key, object, original);
}

function shuffle(list) {
    for (let i = list.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [list[i], list[j]] = [list[j], list[i]];
    }
}

function build({sources, keys, light = false, selfDefending = true, stringCalls = true, messageCodec, flattenPercent = -1}) {
    const methodFlatten = flattenPercent >= 0 ? flattenPercent / 100 : light ? 0 : .05;
    const wrapperFlatten = flattenPercent >= 0 ? flattenPercent / 100 : light ? 0 : .10;
    const names = Object.keys(keys);
    if (names.length < 3 || names.length > 5) throw new Error('Expected 3–5 chunks');
    const shells = Object.create(null), methods = [];
    for (const [name, source] of Object.entries(sources)) {
        // Compress each complete module before distributing methods across blocks.
        const compactSource = minify(source, {compress: {sequences: false, unused: false}, mangle: false}).code;
        const keep = messageCodec && name === 'widget' ? [
            'checkMessageFunction', 'deriveMessageKey', 'cryptMessageLayer', 'packMessageLayer', 'messageParity', 'encode'
        ] : [];
        let prepared = renameBindings(compactSource, keep, 1);
        if (keep.length) {
            // Preserve the exact function source used for the runtime digest.
            const marker = /\bDINO_MESSAGE_CODEC\b/g;
            if ((prepared.match(marker) || []).length !== 1) throw new Error('Missing message codec');
            prepared = prepared.replace(marker, () => messageCodec);
        }
        const result = splitModule(name, prepared);
        shells[name] = result.shell;
        methods.push(...result.extracted);
    }
    if (methods.length < names.length || new Set(methods.map(method => method.name)).size !== methods.length) {
        throw new Error('Missing or duplicate instance methods');
    }
    shuffle(methods);
    // Allocate larger functions first, with randomized ties and block identities.
    methods.sort((a, b) => b.source.length - a.source.length);
    const shellSlots = names.slice();
    shuffle(shellSlots);
    const modules = Object.keys(shells);
    const shellsByBlock = Object.fromEntries(names.map(name => [name, {}]));
    modules.forEach((module, index) => {
        shellsByBlock[shellSlots[index % names.length]][module] = shells[module];
    });
    const blocks = names.map(name => {
        const assigned = shellsByBlock[name];
        return {name, assigned, size: JSON.stringify(assigned).length, groups: Object.create(null)};
    });
    // Spread all forms across the generation without assigning a fixed form to any method.
    const forms = methods.map((_, index) => index % METHOD_FORM_COUNT);
    shuffle(forms);
    for (const [index, method] of methods.entries()) {
        const unused = blocks.filter(block => !Object.keys(block.groups).length);
        const candidates = (unused.length ? unused : blocks).slice().sort((a, b) => a.size - b.size).slice(0, 2);
        const block = candidates[randomInt(candidates.length)];
        const rendered = renderMethod(method, forms[index]);
        (block.groups[method.module] ||= []).push(rendered);
        block.size += rendered.length;
    }
    const chunks = blocks.map(({name, assigned, groups}) => {
        const moduleNames = Object.keys(groups);
        shuffle(moduleNames);
        const compiled = Object.create(null);
        for (const module of moduleNames) {
            shuffle(groups[module]);
            const methods = 'const dinoMethodGroup={' + groups[module].join(',\n') + '};';
            // Keep generated helpers inside each group while retaining access to
            // the original module's lexical bindings.
            const transformed = obfuscate(methods, {
                compact: true, identifierNamesGenerator: 'mangled', renameGlobals: false,
                reservedNames: ['^dinoMethodGroup$'],
                stringArray: true, stringArrayThreshold: light ? .05 : .1, stringArrayEncoding: [],
                stringArrayCallsTransform: stringCalls,
                stringArrayCallsTransformThreshold: 0.5,
                stringArrayWrappersCount: 1, stringArrayWrappersChainedCalls: false,
                stringArrayWrappersType: 'function', stringArrayWrappersParametersMaxCount: 2,
                transformObjectKeys: false, simplify: true,
                controlFlowFlattening: methodFlatten > 0, controlFlowFlatteningThreshold: methodFlatten,
                deadCodeInjection: false, selfDefending
            }).getObfuscatedCode();
            const implementation = selfDefending ? transformed : minify(transformed, {compress: {passes: 2}}).code;
            compiled[module] = '...(()=>{' + implementation + 'return dinoMethodGroup;})()';
        }
        if (!moduleNames.length) throw new Error('Empty random block');
        return {name, payload: JSON.stringify({
            key: keys[name], groups: compiled,
            shells: assigned
        })};
    });
    for (const chunk of chunks) chunk.digest = createHash('sha256').update(chunk.payload).digest('hex');
    const peers = chunks.slice();
    shuffle(peers);
    for (const [i, chunk] of peers.entries()) {
        const peer = peers[(i + 1) % peers.length];
        // Keep the large payload in one literal to avoid expanding templates.
        const source = '(function(p){window.__DINO_REGISTER_PART__(' + JSON.stringify(chunk.name) +
            ',p,' + JSON.stringify(peer.name) + ',' + JSON.stringify(peer.digest) + ');})(DINO_PART_PAYLOAD);';
        const wrapper = obfuscate(renameBindings(source), {
            compact: true, identifierNamesGenerator: 'hexadecimal',
            reservedNames: [bindingPattern],
            stringArray: true, stringArrayEncoding: [], stringArrayThreshold: light ? .75 : 1,
            stringArrayRotate: true, stringArrayShuffle: true, simplify: true,
            controlFlowFlattening: wrapperFlatten > 0, controlFlowFlatteningThreshold: wrapperFlatten,
            deadCodeInjection: false, selfDefending, debugProtection: false
        }).getObfuscatedCode();
        const marker = /\bDINO_PART_PAYLOAD\b/g;
        if ((wrapper.match(marker) || []).length !== 1) throw new Error('Invalid registration wrapper');
        chunk.code = wrapper.replace(marker, () => JSON.stringify(chunk.payload));
    }
    return Object.fromEntries(chunks.map(({name, code, digest}) => [name, {code, digest}]));
}

if (require.main === module) {
    let input = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', data => { input += data; });
    process.stdin.on('end', () => {
        try { process.stdout.write(JSON.stringify(build(JSON.parse(input)))); }
        catch (error) { console.error(error.message); process.exitCode = 1; }
    });
}
module.exports = {build, splitModule, renderMethod, METHOD_FORM_COUNT};
