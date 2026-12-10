'use strict';

const {isIP} = require('node:net');

function canonicalIp(value) {
    const family = isIP(value);
    if (family === 4) return value;
    if (family !== 6 || value.includes('%')) return '';
    const normalized = new URL('http://[' + value + ']/').hostname.slice(1, -1);
    const [left, right] = normalized.split('::');
    const head = left ? left.split(':') : [];
    const tail = right ? right.split(':') : [];
    const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
    if (groups.slice(0, 5).every(group => group === '0') && groups[5] === 'ffff') {
        return groups.slice(6).flatMap(group => {
            const number = parseInt(group, 16);
            return [number >> 8, number & 255];
        }).join('.');
    }
    return groups.map(group => group.padStart(4, '0')).join(':');
}

function fingerprintWire(value) {
    if (value === null) return 'n';
    if (Array.isArray(value)) return '[' + value.map(fingerprintWire).join(',') + ']';
    if (typeof value === 'string') return 's' + Buffer.from(value).toString('base64');
    if (typeof value === 'boolean') return value ? 't' : 'f';
    const bytes = Buffer.alloc(8);
    bytes.writeDoubleBE(value === 0 ? 0 : value);
    return 'd' + bytes.toString('hex');
}

module.exports = {canonicalIp, fingerprintWire};
