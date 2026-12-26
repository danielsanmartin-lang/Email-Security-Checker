// rdap.js
// Metadatos de registro de un dominio por RDAP (RFC 9083), preguntando directamente al
// registro de su TLD, el que indica el bootstrap de IANA (RFC 9224). Sin intermediarios.
//
// Sirve para dos cosas:
//   1. Dominio auditado: registrador (permite detectar registradores corporativos de
//      protección de marca como MarkMonitor, CSC o Com Laude), antigüedad y vencimiento.
//   2. Dominios parecidos: uno registrado hace unas semanas que ya recibe correo es la
//      señal más clara de una campaña en preparación, y en uno antiguo un certificado
//      reciente suele ser una renovación.
//
// No todos los TLD publican RDAP: muchos ccTLD (.es, .de, .io, .eu, .it…) no están en el
// bootstrap. Entonces no se sabe, y se dice así. Las consultas van al registro del TLD,
// nunca a los servidores del dominio auditado.
import { timeoutSignal, abortError, withSignal } from './utils.js';

const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const RDAP_TIMEOUT = 6000;
// La información de registro no cambia de un análisis a otro.
const RDAP_CACHE_TTL = 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

// Registradores corporativos especializados en gestión y protección de marca empresarial.
// Su presencia suele indicar una organización grande o con presupuesto dedicado de marca.
export const CORPORATE_REGISTRARS = [
    'markmonitor',
    'csc corporate domains',
    'corporation service company',
    'safenames',
    'com laude',
    'nom-iq',
    'brandsight',
    'clarivate',
    'godaddy corporate domains',
    'lexsynergy',
    'netnames',
    'encirca',
    'valideus',
    'abion',
    'ports group',
    'corsearch',
    'eurodns',
    'ascio'
];

export function isCorporateRegistrar(name) {
    if (!name) return false;
    const lower = String(name).toLowerCase();
    return CORPORATE_REGISTRARS.some(p => lower.includes(p));
}

function extractRegistrarName(json) {
    for (const ent of (json && json.entities) || []) {
        const roles = Array.isArray(ent.roles) ? ent.roles.map(r => String(r).toLowerCase()) : [];
        if (!roles.includes('registrar')) continue;
        const vcard = Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1]) ? ent.vcardArray[1] : [];
        const fn = vcard.find(prop => Array.isArray(prop) && String(prop[0]).toLowerCase() === 'fn' && typeof prop[3] === 'string');
        if (fn && fn[3].trim()) return fn[3].trim();
        if (typeof ent.handle === 'string' && ent.handle.trim()) return ent.handle.trim();
    }
    return null;
}

/**
 * Extrae registrador, fechas de alta/vencimiento y antigüedad de una respuesta RDAP
 * RFC 9083. Devuelve null si la respuesta no aporta ningún dato útil.
 */
export function parseRdapDomain(json, domain = '', now = Date.now()) {
    if (!json || typeof json !== 'object') return null;
    const events = Array.isArray(json.events) ? json.events : [];
    const pickDate = (action) => {
        const ev = events.find(e => e && String(e.eventAction).toLowerCase() === action);
        return ev && !Number.isNaN(Date.parse(ev.eventDate)) ? ev.eventDate : null;
    };
    const registered = pickDate('registration');
    const expires = pickDate('expiration');
    const registrar = extractRegistrarName(json);
    if (!registered && !registrar && !expires) return null;
    const ageDays = registered ? Math.max(0, Math.floor((now - Date.parse(registered)) / DAY_MS)) : null;
    const ageYears = ageDays != null ? Math.floor(ageDays / 365.25) : null;
    const statuses = Array.isArray(json.status) ? json.status.map(s => String(s).toLowerCase()) : [];
    return {
        domain: String(domain || json.ldhName || '').toLowerCase(),
        registered,
        expires,
        ageDays,
        ageYears,
        registrar,
        corporateRegistrar: isCorporateRegistrar(registrar),
        locked: statuses.some(s => s.includes('transfer prohibited') || s.includes('delete prohibited'))
    };
}

// Registrado hace menos que esto: dominio nuevo.
export const NEW_DOMAIN_DAYS = 90;
// Se miran los parecidos que reciben correo, hasta este número. RDAP no tiene la cuota de
// los logs CT, pero cada registro limita las consultas por IP.
export const LOOKALIKE_AGE_MAX = 10;
const CONCURRENCY = 3;

let _bootstrap = null;
const _cache = new Map();

async function _fetchJson(url, signal) {
    const timeout = timeoutSignal(RDAP_TIMEOUT, signal);
    try {
        const res = await fetch(url, { signal: timeout.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } finally {
        timeout.done();
    }
}

// TLD → URL base de su servicio RDAP (solo https). Trabajo compartido: lo pide el primero
// y lo aprovechan los demás, así que no se cancela con la señal de ninguno.
function _loadBootstrap() {
    if (!_bootstrap) {
        _bootstrap = _fetchJson(BOOTSTRAP_URL).then((json) => {
            const map = new Map();
            for (const [tlds, urls] of json.services || []) {
                const url = (urls || []).find(u => String(u).startsWith('https://'));
                if (!url) continue;
                for (const tld of tlds) map.set(String(tld).toLowerCase(), url.endsWith('/') ? url : `${url}/`);
            }
            return map;
        });
        // Un fallo no se queda cacheado: el siguiente análisis lo vuelve a intentar.
        _bootstrap.catch(() => { _bootstrap = null; });
    }
    return _bootstrap;
}

// El sufijo más largo que tenga servicio (RFC 9224 §4).
function _baseFor(map, name) {
    const labels = name.split('.');
    for (let i = 1; i < labels.length; i++) {
        const base = map.get(labels.slice(i).join('.'));
        if (base) return base;
    }
    return null;
}

/**
 * Consulta RDAP completa para un dominio (registrador, alta, vencimiento). Devuelve null
 * si el TLD no publica RDAP, la respuesta no trae datos útiles o el registro no contesta.
 * Solo rechaza si se cancela.
 */
export async function getDomainRdap(domain, { signal, now = Date.now() } = {}) {
    if (signal && signal.aborted) throw abortError();
    const name = String(domain).trim().toLowerCase();
    const hit = _cache.get(name);
    if (hit && Date.now() - hit.at < RDAP_CACHE_TTL) return hit.info;
    let info = null;
    try {
        const base = _baseFor(await withSignal(_loadBootstrap(), signal), name);
        if (base) {
            const json = await _fetchJson(`${base}domain/${encodeURIComponent(name)}`, signal);
            info = parseRdapDomain(json, name, now);
        }
    } catch {
        if (signal && signal.aborted) throw abortError();
        return null; // sin cachear: puede ser un fallo pasajero
    }
    _cache.set(name, { info, at: Date.now() });
    return info;
}

/**
 * Fecha de registro de `domain` (ISO 8601), o null si no se sabe: el TLD no publica RDAP,
 * la respuesta no trae el evento o el registro no contesta. Solo rechaza si se cancela.
 * @returns {Promise<string|null>}
 */
export async function getRegistrationDate(domain, { signal } = {}) {
    const info = await getDomainRdap(domain, { signal });
    return info ? info.registered : null;
}

/** Vacía la caché de fechas y el bootstrap (tests). */
export function clearRdapCache() {
    _cache.clear();
    _bootstrap = null;
}

/**
 * Marca qué parecidos se van a fechar (`age: { status: 'checking' }`): los que reciben
 * correo, hasta LOOKALIKE_AGE_MAX. Se llama ANTES de pintar el panel, como
 * markLookalikeCertChecks.
 */
export function markLookalikeAgeChecks(lookalike, max = LOOKALIKE_AGE_MAX) {
    const picked = ((lookalike && lookalike.found) || []).filter(f => f.kind === 'mx').slice(0, max);
    for (const f of picked) f.age = { status: 'checking' };
    return picked;
}

/** Lee la fecha de registro: dominio nuevo, antiguo o sin fecha. */
export function lookalikeAgeStatus(registered, now = Date.now()) {
    if (!registered) return { status: 'unknown' };
    const days = Math.max(0, Math.floor((now - Date.parse(registered)) / DAY_MS));
    return { status: days <= NEW_DOMAIN_DAYS ? 'new' : 'old', registered, days };
}

/**
 * Rellena `age` en los parecidos marcados, de CONCURRENCY en CONCURRENCY. Modifica
 * `lookalike` y lo devuelve.
 */
export async function checkLookalikeAges(lookalike, { signal, now = Date.now() } = {}) {
    const queue = ((lookalike && lookalike.found) || []).filter(f => f.age && f.age.status === 'checking');
    const worker = async () => {
        while (queue.length) {
            if (signal && signal.aborted) throw abortError();
            const f = queue.shift();
            f.age = lookalikeAgeStatus(await getRegistrationDate(f.domain, { signal }), now);
        }
    };
    await Promise.all(Array.from({ length: CONCURRENCY }, worker));
    return lookalike;
}
