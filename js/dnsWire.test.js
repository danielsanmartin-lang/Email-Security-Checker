import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { encodeDnsQuery, decodeDnsMessage, dohWireUrl, RR_TYPES } from './dnsWire.js';
import { queryDNS, clearDnsCache } from './api.js';
import { saveSettings, resolverChain, DEFAULT_SETTINGS } from './settings.js';

const enc = new TextEncoder();
const u16 = (n) => [n >> 8, n & 0xff];
const name = (n) => [...n.split('.').flatMap(l => [l.length, ...enc.encode(l)]), 0];
const str = (s) => [enc.encode(s).length, ...enc.encode(s)];
// Respuesta a "ex.com": cada registro apunta con compresión (0xc00c) al nombre de la pregunta.
function message(records, flags = 0x8180) {
    const body = [...u16(0), ...u16(flags), ...u16(1), ...u16(records.length), ...u16(0), ...u16(0), ...name('ex.com'), ...u16(1), ...u16(1)];
    for (const [type, data] of records) body.push(0xc0, 0x0c, ...u16(type), ...u16(1), 0, 0, 1, 44, ...u16(data.length), ...data);
    return Uint8Array.from(body).buffer;
}
const dataOf = (type, bytes) => decodeDnsMessage(message([[RR_TYPES[type] || type, bytes]])).Answer[0].data;

describe('encodeDnsQuery', () => {
    it('codifica la pregunta y pide recursión y validación', () => {
        const q = [...encodeDnsQuery('ex.com.', 'MX')];
        expect(q.slice(2, 4)).toEqual([0x01, 0x20]);
        expect(q.slice(12, 24)).toEqual([...name('ex.com'), 0, 15, 0, 1]);
    });
    it('va en base64url, sin relleno', () => {
        expect(dohWireUrl('https://r.example/dns-query', 'ex.com', 'A')).toMatch(/^https:\/\/r\.example\/dns-query\?dns=[A-Za-z0-9_-]+$/);
    });
    it('rechaza lo que no cabe en DNS', () => {
        expect(() => encodeDnsQuery('a..com', 'A')).toThrow();
        expect(() => encodeDnsQuery(`${'a'.repeat(64)}.com`, 'A')).toThrow();
        expect(() => encodeDnsQuery(Array(60).fill('abcde').join('.'), 'A')).toThrow();
        expect(() => encodeDnsQuery('ex.com', 'RARO')).toThrow();
    });
});

describe('decodeDnsMessage', () => {
    it('da la misma forma que la API JSON', () => {
        expect(decodeDnsMessage(message([[1, [192, 0, 2, 1]]], 0x81a0))).toEqual({
            Status: 0, TC: false, AD: true, Answer: [{ name: 'ex.com.', type: 1, TTL: 300, data: '192.0.2.1' }]
        });
        expect(decodeDnsMessage(message([], 0x8183))).toEqual({ Status: 3, TC: false, AD: false });
    });
    it('cada tipo, en el texto que esperan los analizadores', () => {
        expect(dataOf('MX', [...u16(10), 2, 109, 120, 0xc0, 0x0c])).toBe('10 mx.ex.com.');
        expect(dataOf('CNAME', name('otro.net'))).toBe('otro.net.');
        expect(dataOf('SRV', [...u16(100), ...u16(1), ...u16(443), ...name('sip.net')])).toBe('100 1 443 sip.net.');
        expect(dataOf('TXT', [...str('v=spf1 '), ...str('-all')])).toBe('"v=spf1 " "-all"');
        expect(dataOf('TXT', str('dice "hola" \\'))).toBe('"dice \\"hola\\" \\\\"');
        expect(dataOf('TLSA', [3, 1, 1, 0xab, 0x01])).toBe('3 1 1 ab01');
        expect(dataOf('DS', [...u16(2371), 13, 2, 0xb1])).toBe('2371 13 2 b1');
        expect(dataOf('DNSKEY', [...u16(257), 3, 13, 1, 2, 3])).toBe('257 3 13 AQID');
        expect(dataOf('CAA', [0, ...str('issue'), ...enc.encode('ca.net')])).toBe('0 issue "ca.net"');
        expect(dataOf('SOA', [...name('ns.net'), ...name('adm.net'), ...[1, 2, 3, 4, 5].flatMap(n => [0, 0, 0, n])])).toBe('ns.net. adm.net. 1 2 3 4 5');
        expect(dataOf(99, [1, 255])).toBe('\\# 2 01ff');
    });
    it('IPv6 en forma corta', () => {
        const v6 = (...g) => dataOf('AAAA', g.flatMap(u16));
        expect(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)).toBe('2606:4700:4700::1111');
        expect(v6(0, 0, 0, 0, 0, 0, 0, 1)).toBe('::1');
        expect(v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)).toBe('2001:db8::');
        expect(v6(0x2001, 0, 0, 1, 0, 0, 0, 1)).toBe('2001:0:0:1::1');
        expect(v6(0x2001, 0xdb8, 0, 1, 2, 3, 4, 5)).toBe('2001:db8:0:1:2:3:4:5');
        expect(v6(0x2001, 0xd10, 0, 0, 1, 2, 3, 4)).toBe('2001:d10::1:2:3:4');
    });
    it('un mensaje cortado, en bucle o que no es una respuesta es un error, no un "sin registros"', () => {
        const ok = message([[1, [192, 0, 2, 1]]]);
        expect(() => decodeDnsMessage(ok.slice(0, ok.byteLength - 2))).toThrow();
        expect(() => decodeDnsMessage(message([], 0x0100))).toThrow('Not a DNS response');
        expect(() => decodeDnsMessage(new ArrayBuffer(0))).toThrow();
        const loop = message([[5, [0xc0, 0]]]);
        const at = loop.byteLength - 2;
        new Uint8Array(loop).set([0xc0, at], at);
        expect(() => decodeDnsMessage(loop)).toThrow('loop');
    });
});

describe('Quad9 como resolver elegido', () => {
    beforeEach(() => { clearDnsCache(); saveSettings({ ...DEFAULT_SETTINGS, resolver: 'quad9' }); });
    afterEach(() => { vi.restoreAllMocks(); saveSettings({ ...DEFAULT_SETTINGS }); });

    it('contesta él, sin pasar por el respaldo', async () => {
        global.fetch = vi.fn(async () => ({ ok: true, status: 200, arrayBuffer: async () => message([[16, str('v=spf1 -all')]]) }));
        const r = await queryDNS('ex.com', 'TXT');
        expect(r.Answer[0].data).toBe('"v=spf1 -all"');
        expect(global.fetch).toHaveBeenCalledTimes(1);
        const [url, init] = global.fetch.mock.calls[0];
        expect(new URL(url).host).toBe('dns.quad9.net');
        expect(init.headers.Accept).toBe('application/dns-message');
    });

    it('un nombre que no se puede codificar lo salta y deja a los demás', () => {
        expect(resolverChain('a..com', 'TXT').map(r => r.label)).toEqual(['Google', 'Cloudflare']);
    });
});
