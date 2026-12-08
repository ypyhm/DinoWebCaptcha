'use strict';

const {parse} = require('acorn');
const {analyze} = require('eslint-scope');
const {traverse} = require('estraverse');
const {randomBytes} = require('node:crypto');

const bindingPattern = '^_v[0-9a-f]{2,6}_[a-z0-9]+$';

function renameBindings(source, keep = [], prefixBytes = 3) {
    const tree = parse(source, {ecmaVersion: 'latest', ranges: true});
    const scopes = analyze(tree, {ecmaVersion: 2022, optimistic: true});
    const preserved = new Set(keep);
    const used = new Set(keep);
    const shorthand = new Map();
    traverse(tree, {fallback: 'iteration', enter(node) {
        if (node.type === 'Identifier') used.add(node.name);
        if (node.type === 'WithStatement' ||
            (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'eval')) {
            throw new Error('Cannot rename bindings with dynamic scope');
        }
        if (node.type === 'Property' && node.shorthand) {
            const target = node.value.type === 'AssignmentPattern' ? node.value.left : node.value;
            shorthand.set(target.start, source.slice(node.key.start, node.key.end));
        }
    }});

    const prefix = '_v' + randomBytes(prefixBytes).toString('hex') + '_';
    let sequence = 0;
    function allocate() {
        let name;
        do { name = prefix + (sequence++).toString(36); } while (used.has(name));
        used.add(name);
        return name;
    }

    const declarations = new Map();
    const edits = new Map();
    function replace(node, name) {
        const key = shorthand.get(node.start);
        edits.set(node.start, [node.start, node.end, key ? key + ': ' + name : name]);
    }

    for (const scope of scopes.scopes) {
        for (const binding of scope.variables) {
            if (!binding.identifiers.length || preserved.has(binding.name)) continue;
            // A class declaration shares its identifier with its inner class scope.
            const name = binding.identifiers.map(id => declarations.get(id.start)).find(Boolean) || allocate();
            for (const id of binding.identifiers) {
                declarations.set(id.start, name);
                replace(id, name);
            }
            for (const reference of binding.references) replace(reference.identifier, name);
        }
    }

    let cursor = 0;
    const parts = [];
    for (const [start, end, replacement] of Array.from(edits.values()).sort((left, right) => left[0] - right[0])) {
        parts.push(source.slice(cursor, start), replacement);
        cursor = end;
    }
    parts.push(source.slice(cursor));
    return parts.join('');
}

module.exports = {renameBindings, bindingPattern};
