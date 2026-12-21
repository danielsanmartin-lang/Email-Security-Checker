// dnsWire.js
// DNS sobre HTTPS en formato binario (RFC 8484), para los resolvers que no ofrecen la API
// JSON. Quad9 la retiró en mayo de 2025: su DoH estándar solo habla application/dns-message.
//
// decodeDnsMessage devuelve la MISMA forma que la API JSON de Google y Cloudflare
// ({ Status, TC, AD, Answer: [{ name, type, TTL, data }] }), así que el resto de la app no
// distingue de dónde viene la respuesta.

export const DNS_MESSAGE = 'application/dns-message';

export const RR_TYPES = {
    A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33,
    DS: 43, DNSKEY: 48, TLSA: 52, CAA: 257
};
const OPT = 41;
// Tamaño que se anuncia en EDNS: sin él, el resolver recorta a 512 bytes los TXT largos.
const EDNS_SIZE = 4096;
// RD (recursión) + AD: pedir AD es lo que hace que el resolver diga si validó con DNSSEC.
const QUERY_FLAGS = 0x0120;

/** Consulta DNS en binario. Lanza si el nombre o el tipo no se pueden codificar. */
export function encodeDnsQuery(name, type) {
    const qtype = RR_TYPES[type];
    if (!qtype) throw new Error(`Unsupported DNS type: ${type}`);
    const encoder = new TextEncoder();
    const qname = [];
    for (const label of String(name).replace(/\.$/, '').split('.')) {
        const bytes = encoder.encode(label);
        if (!bytes.length || bytes.length > 63) throw new Error('Invalid DNS label');
        qname.push(bytes.length, ...bytes);
    }
    qname.push(0);
    if (qname.length > 255) throw new Error('DNS name too long');
    const u16 = (n) => [n >> 8, n & 0xff];
    return Uint8Array.from([
        // ID 0: recomendado en DoH para que la respuesta se pueda cachear (RFC 8484 §4.1).
        ...u16(0), ...u16(QUERY_FLAGS), ...u16(1), ...u16(0), ...u16(0), ...u16(1),
        ...qname, ...u16(qtype), ...u16(1),
        0, ...u16(OPT), ...u16(EDNS_SIZE), 0, 0, 0, 0, ...u16(0)
    ]);
}

/** URL GET de RFC 8484: la consulta va en `dns`, en base64url sin relleno. */
export function dohWireUrl(base, name, type) {
    const b64 = btoa(String.fromCharCode(...encodeDnsQuery(name, type)));
    return `${base}?dns=${b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}`;
}

/** Lee un nombre, siguiendo los punteros de compresión. Devuelve { name, next }. */
function readName(view, start) {
    const labels = [];
    let pos = start;
    let next = -1;
    let jumps = 0;
    for (;;) {
        const len = view.getUint8(pos);
        if (len === 0) {
            if (next < 0) next = pos + 1;
            break;
        }
        if ((len & 0xc0) === 0xc0) {
            // Un mensaje manipulado puede apuntar en círculo: tope de saltos.
            if (++jumps > 64) throw new Error('DNS compression loop');
            if (next < 0) next = pos + 2;
            pos = view.getUint16(pos) & 0x3fff;
            continue;
        }
        if (len & 0xc0) throw new Error('Invalid DNS label');
        labels.push(text(bytesAt(view, pos + 1, len)));
        pos += len + 1;
    }
    return { name: `${labels.join('.')}.`, next };
}

function bytesAt(view, pos, len) {
    if (pos + len > view.byteLength) throw new Error('Truncated DNS message');
    return new Uint8Array(view.buffer, view.byteOffset + pos, len);
}
const text = (bytes) => new TextDecoder().decode(bytes);
const hex = (bytes) => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
const quoted = (s) => `"${s.replace(/(["\\])/g, '\\$1')}"`;

/** El RDATA en el mismo texto que da la API JSON. */
function readData(view, type, pos, len) {
    const end = pos + len;
    const u8 = (at) => view.getUint8(at);
    const u16 = (at) => view.getUint16(at);
    const u32 = (at) => view.getUint32(at);
    switch (type) {
        case RR_TYPES.A: return [...bytesAt(view, pos, len)].join('.');
        case RR_TYPES.AAAA: return ipv6(view, pos);
        case RR_TYPES.NS:
        case RR_TYPES.CNAME:
        case RR_TYPES.PTR: return readName(view, pos).name;
        case RR_TYPES.MX: return `${u16(pos)} ${readName(view, pos + 2).name}`;
        case RR_TYPES.SRV: return `${u16(pos)} ${u16(pos + 2)} ${u16(pos + 4)} ${readName(view, pos + 6).name}`;
        case RR_TYPES.SOA: {
            const mname = readName(view, pos);
            const rname = readName(view, mname.next);
            const nums = [0, 4, 8, 12, 16].map(o => u32(rname.next + o));
            return `${mname.name} ${rname.name} ${nums.join(' ')}`;
        }
        case RR_TYPES.TXT: {
            // Un TXT son varias cadenas de hasta 255 bytes, que el lector concatena.
            const parts = [];
            for (let at = pos; at < end; at += u8(at) + 1) parts.push(quoted(text(bytesAt(view, at + 1, u8(at)))));
            return parts.join(' ');
        }
        case RR_TYPES.TLSA: return `${u8(pos)} ${u8(pos + 1)} ${u8(pos + 2)} ${hex(bytesAt(view, pos + 3, len - 3))}`;
        case RR_TYPES.DS: return `${u16(pos)} ${u8(pos + 2)} ${u8(pos + 3)} ${hex(bytesAt(view, pos + 4, len - 4))}`;
        case RR_TYPES.DNSKEY: return `${u16(pos)} ${u8(pos + 2)} ${u8(pos + 3)} ${btoa(String.fromCharCode(...bytesAt(view, pos + 4, len - 4)))}`;
        case RR_TYPES.CAA: {
            const tagLen = u8(pos + 1);
            const tag = text(bytesAt(view, pos + 2, tagLen));
            return `${u8(pos)} ${tag} ${quoted(text(bytesAt(view, pos + 2 + tagLen, len - 2 - tagLen)))}`;
        }
        // Formato genérico de RFC 3597 para lo que no se conoce.
        default: return `\\# ${len} ${hex(bytesAt(view, pos, len))}`;
    }
}

/** IPv6 en su forma corta (RFC 5952): la racha de ceros más larga se escribe "::". */
function ipv6(view, pos) {
    const groups = Array.from({ length: 8 }, (_, i) => view.getUint16(pos + i * 2).toString(16));
    const runs = [...groups.join(':').matchAll(/(?:^|:)0(?::0)+(?=:|$)/g)];
    if (!runs.length) return groups.join(':');
    const longest = runs.reduce((a, b) => (b[0].length > a[0].length ? b : a));
    // `^` también casa al principio: los ceros de la racha se cuentan, no la longitud.
    const zeros = longest[0].split(':').filter(Boolean).length;
    const before = groups.join(':').slice(0, longest.index).split(':').filter(Boolean);
    return `${before.join(':')}::${groups.slice(before.length + zeros).join(':')}`;
}

/**
 * Respuesta DNS binaria → la forma de la API JSON.
 * @param {ArrayBuffer} buffer
 * @throws si el mensaje está cortado o mal formado
 */
export function decodeDnsMessage(buffer) {
    const view = new DataView(buffer);
    const flags = view.getUint16(2);
    if (!(flags & 0x8000)) throw new Error('Not a DNS response');
    const questions = view.getUint16(4);
    const answers = view.getUint16(6);
    let pos = 12;
    for (let i = 0; i < questions; i++) pos = readName(view, pos).next + 4;
    const Answer = [];
    for (let i = 0; i < answers; i++) {
        const { name, next } = readName(view, pos);
        const type = view.getUint16(next);
        const len = view.getUint16(next + 8);
        const start = next + 10;
        bytesAt(view, start, len); // comprueba que el registro cabe en el mensaje
        Answer.push({ name, type, TTL: view.getUint32(next + 4), data: readData(view, type, start, len) });
        pos = start + len;
    }
    return {
        Status: flags & 0x000f,
        TC: !!(flags & 0x0200),
        AD: !!(flags & 0x0020),
        ...(Answer.length ? { Answer } : {})
    };
}
