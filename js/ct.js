// ct.js
// Certificate Transparency: qué nombres de un dominio aparecen en certificados públicos.
// Lo comparten el detector de awareness (subdominios delegados a un vendor), el hospedaje
// del correo (owa., webmail.… en un certificado), los subdominios con correo y los
// dominios parecidos (¿alguien ha sacado un certificado para él hace poco?).
//
// Primero se pregunta al servicio propio de la app (worker/realm.js, /ct), que tiene caché
// compartida y puede esperar más a las fuentes. Si está apagado en Ajustes, falla, viene
// vacío o tarda, el navegador consulta directamente dos fuentes públicas con CORS:
//   · crt.sh, la primaria. Inestable: devuelve 502 a menudo y es lenta con dominios
//     grandes.
//   · Certspotter (SSLMate), de respaldo. Sin clave admite muy pocas consultas por hora,
//     así que solo se usa cuando crt.sh falla o tarda.
//
// Las consultas viajan a esos terceros con el dominio como parámetro: no tocan ningún
// servidor del dominio auditado.
import { timeoutSignal, abortError, withSignal } from './utils.js';
import { getSettings, APP_SERVICE_URL } from './settings.js';

const CT_TIMEOUT = 10000;
// Si crt.sh no ha contestado en este tiempo, se pregunta también a Certspotter y gana la
// primera respuesta con nombres. No antes: cada consulta a Certspotter gasta una cuota
// muy pequeña.
const CT_HEDGE_DELAY = 4000;
// Los logs CT son frágiles y con cuota: se cachea incluso la respuesta vacía.
const CT_CACHE_TTL = 60 * 60 * 1000;

const _namesCache = new Map();
const _namesInflight = new Map();

// crt.sh se cae a menudo (502) o se queda colgado hasta el tiempo límite. Tras un fallo
// se deja de preguntarle un rato y se va directo a Certspotter: si no, una caída costaba
// 10 s en cada consulta (y los dominios parecidos se miran en serie).
const CRTSH_COOLDOWN = 5 * 60 * 1000;
let _crtShDownUntil = 0;
const crtShUp = () => Date.now() >= _crtShDownUntil;
function _markCrtShDown() {
    _crtShDownUntil = Date.now() + CRTSH_COOLDOWN;
}

// Lo mismo con el servicio propio: si falla una vez, un rato sin él.
let _serviceDownUntil = 0;
const serviceUp = () => getSettings().lookupIdentityRealm && Date.now() >= _serviceDownUntil;

async function _fetchService(domain, exact, signal) {
    try {
        return await _fetchJson(`${APP_SERVICE_URL}/ct?domain=${encodeURIComponent(domain)}${exact ? '&exact=1' : ''}`, signal,
            { credentials: 'omit', referrerPolicy: 'no-referrer' });
    } catch (e) {
        if (!(signal && signal.aborted)) _serviceDownUntil = Date.now() + CRTSH_COOLDOWN;
        throw e;
    }
}

async function _fetchJson(url, signal, init = {}) {
    const timeout = timeoutSignal(CT_TIMEOUT, signal);
    try {
        const res = await fetch(url, { ...init, signal: timeout.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } finally {
        timeout.done();
    }
}

const cleanName = (n) => String(n).trim().toLowerCase();

// Solo certificados vigentes y sin duplicados: lo que importa es la infraestructura de
// hoy, y con dominios grandes la respuesta completa pesa megas.
async function _crtShNames(domain) {
    const json = await _fetchJson(`https://crt.sh/?q=%.${encodeURIComponent(domain)}&output=json&exclude=expired&deduplicate=Y`)
        .catch((err) => {
            _markCrtShDown();
            throw err;
        });
    const names = new Set();
    for (const entry of json) {
        if (entry.name_value) entry.name_value.split('\n').forEach(n => names.add(cleanName(n)));
        if (entry.common_name) names.add(cleanName(entry.common_name));
    }
    return [...names];
}

async function _certspotterNames(domain) {
    const json = await _fetchJson(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`);
    const names = new Set();
    for (const entry of json) {
        for (const n of (entry.dns_names || [])) names.add(cleanName(n));
    }
    return [...names];
}

/**
 * El servicio propio primero; las fuentes directas si falla, viene vacío o tarda más de
 * CT_HEDGE_DELAY. Gana la primera respuesta con nombres. Nunca rechaza.
 */
function _queryCtNames(domain) {
    if (!serviceUp()) return _queryDirectNames(domain);
    return new Promise((resolve) => {
        let direct = null;
        const goDirect = () => {
            clearTimeout(timer);
            if (!direct) direct = _queryDirectNames(domain).then((names) => { if (names.length || serviceDone) resolve(names); return names; });
            return direct;
        };
        let serviceDone = false;
        const timer = setTimeout(goDirect, CT_HEDGE_DELAY);
        _fetchService(domain, false)
            .then((body) => (Array.isArray(body.names) ? body.names.map(cleanName) : []), () => [])
            .then((names) => {
                serviceDone = true;
                if (!names.length) return goDirect().then(resolve);
                clearTimeout(timer);
                return resolve(names);
            });
    });
}

/**
 * crt.sh primero; Certspotter si crt.sh falla, devuelve vacío o tarda más de
 * CT_HEDGE_DELAY. Gana la primera respuesta con nombres; si ambas fallan o vienen vacías,
 * []. Nunca rechaza.
 */
function _queryDirectNames(domain) {
    return new Promise((resolve) => {
        let done = false;
        let pending = 0;
        let spotterStarted = false;
        let timer = null;
        const finish = (names) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            resolve(names);
        };
        const onResult = (names) => {
            pending--;
            if (names && names.length) finish(names);
            else if (!spotterStarted) startSpotter();
            else if (pending === 0) finish([]);
        };
        const onError = () => onResult(null);
        const startSpotter = () => {
            if (spotterStarted || done) return;
            spotterStarted = true;
            pending++;
            _certspotterNames(domain).then(onResult, onError);
        };
        // Con crt.sh caído hace poco, directamente Certspotter.
        if (!crtShUp()) {
            startSpotter();
            return;
        }
        pending++;
        _crtShNames(domain).then(onResult, onError);
        timer = setTimeout(startSpotter, CT_HEDGE_DELAY);
    });
}

/**
 * Nombres DNS que aparecen en certificados vigentes de `domain` y sus subdominios, en
 * minúsculas (los comodines conservan su `*.`).
 *
 * Una consulta en vuelo se comparte entre quien la pida, y el resultado se cachea una
 * hora. `signal` retira a ESTE llamante; la consulta, que ya está pedida, termina y se
 * cachea. Con la señal ya cancelada no se pide nada.
 *
 * @param {string} domain
 * @param {{ signal?: AbortSignal }} [opts]
 * @returns {Promise<string[]>} nunca rechaza salvo por cancelación
 */
export function getCtNames(domain, { signal } = {}) {
    if (signal && signal.aborted) return Promise.reject(abortError());
    const key = cleanName(domain);
    const cached = _namesCache.get(key);
    if (cached && Date.now() - cached.ts < CT_CACHE_TTL) return Promise.resolve(cached.data);
    let pending = _namesInflight.get(key);
    if (!pending) {
        pending = _queryCtNames(key).then((data) => {
            _namesCache.set(key, { data, ts: Date.now() });
            _namesInflight.delete(key);
            return data;
        });
        _namesInflight.set(key, pending);
    }
    return withSignal(pending, signal);
}

/** Vacía la caché de nombres y olvida qué fuentes estaban caídas (tests y refresco forzado). */
export function clearCtCache() {
    _namesCache.clear();
    _namesInflight.clear();
    _crtShDownUntil = 0;
    _serviceDownUntil = 0;
}

// "C=US, O=Let's Encrypt, CN=R11" → "Let's Encrypt"
function _issuerOrg(issuerName) {
    // El valor puede ir entre comillas cuando lleva comas: O="DigiCert, Inc."
    const m = String(issuerName || '').match(/(?:^|,\s*)O=(?:"([^"]+)"|([^,]+))/);
    if (m) return (m[1] || m[2]).trim();
    const cn = String(issuerName || '').match(/(?:^|,\s*)CN=([^,]+)/);
    return cn ? cn[1].trim() : null;
}

/**
 * Certificados vigentes emitidos exactamente para `domain` (no para sus subdominios),
 * con su fecha de emisión y su emisor. Para los dominios parecidos: un certificado
 * recién sacado para un dominio que imita a otro y recibe correo es la preparación
 * típica de una campaña.
 *
 * `firstSeen` es la emisión más antigua del historial, caducados incluidos. Dice desde
 * cuándo tiene certificados el nombre, que es lo que permite ver una renovación cuando el
 * registro del TLD no publica la fecha de alta (RDAP). Solo crt.sh guarda el historial;
 * con Certspotter queda en null.
 *
 * El servicio propio primero, luego crt.sh y luego Certspotter. Rechaza si fallan todas (el llamante lo
 * muestra como "no comprobado", que no es lo mismo que "sin certificados").
 *
 * @returns {Promise<{ certs: Array<{ notBefore: string, issuer: string|null }>, firstSeen: string|null }>}
 *          `certs` del más reciente al más antiguo
 */
export async function getCertIssuances(domain, { signal, now = Date.now() } = {}) {
    if (signal && signal.aborted) throw abortError();
    const name = cleanName(domain);
    let all = null;
    let withHistory = false;
    let firstSeen = null;
    if (serviceUp()) {
        try {
            const body = await _fetchService(name, true, signal);
            if (Array.isArray(body.certs)) {
                all = body.certs;
                firstSeen = body.firstSeen || null;
            }
        } catch {
            if (signal && signal.aborted) throw abortError();
        }
    }
    if (!all && crtShUp()) {
        try {
            const json = await _fetchJson(`https://crt.sh/?q=${encodeURIComponent(name)}&output=json&deduplicate=Y`, signal);
            all = json.map(e => ({ notBefore: e.not_before, notAfter: e.not_after, issuer: _issuerOrg(e.issuer_name) }));
            withHistory = true;
        } catch {
            if (signal && signal.aborted) throw abortError();
            _markCrtShDown();
        }
    }
    if (!all) {
        const json = await _fetchJson(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(name)}&expand=issuer`, signal);
        all = json.map(e => ({ notBefore: e.not_before, notAfter: e.not_after, issuer: (e.issuer && (e.issuer.friendly_name || _issuerOrg(e.issuer.name))) || null }));
    }
    const dated = all.filter(c => c.notBefore && !Number.isNaN(Date.parse(c.notBefore)));
    if (withHistory && dated.length) {
        firstSeen = dated.reduce((a, b) => (Date.parse(b.notBefore) < Date.parse(a.notBefore) ? b : a)).notBefore;
    }
    const certs = dated
        .filter(c => !c.notAfter || Number.isNaN(Date.parse(c.notAfter)) || Date.parse(c.notAfter) > now)
        .sort((a, b) => Date.parse(b.notBefore) - Date.parse(a.notBefore))
        .map(({ notBefore, issuer }) => ({ notBefore, issuer }));
    return { certs, firstSeen };
}

// ===== Dominios parecidos con certificado =====
// Un certificado emitido hace poco para un dominio que imita al auditado y recibe correo
// es la preparación típica de una campaña (la web de phishing necesita HTTPS). Se miran
// pocos y en serie: las dos fuentes CT tienen cuota.
export const LOOKALIKE_CERT_MAX = 3;
export const RECENT_CERT_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Marca qué dominios parecidos se van a comprobar (`cert: { status: 'checking' }`): los
 * primeros que reciben correo y no son del auditado. Se llama ANTES de pintar el panel,
 * para que esas filas digan "comprobando" en vez de nada.
 * @returns {Array} las entradas elegidas (las mismas referencias de `lookalike.found`)
 */
export function markLookalikeCertChecks(lookalike, max = LOOKALIKE_CERT_MAX) {
    const picked = ((lookalike && lookalike.found) || []).filter(f => f.kind === 'mx').slice(0, max);
    for (const f of picked) f.cert = { status: 'checking' };
    return picked;
}

/**
 * Lee los certificados de un parecido (getCertIssuances). `firstSeenDays`, cuando hay
 * historial, son los días desde el primer certificado del nombre, caducados incluidos.
 */
export function lookalikeCertStatus({ certs, firstSeen = null }, now = Date.now()) {
    const since = (iso) => Math.max(0, Math.floor((now - Date.parse(iso)) / DAY_MS));
    const history = firstSeen ? { firstSeen, firstSeenDays: since(firstSeen) } : {};
    if (!certs.length) return { status: 'none', ...history };
    const latest = certs[0];
    const days = since(latest.notBefore);
    return {
        status: days <= RECENT_CERT_DAYS ? 'recent' : 'active',
        notBefore: latest.notBefore,
        issuer: latest.issuer,
        days,
        ...history
    };
}

/**
 * Rellena `cert` en los parecidos marcados por markLookalikeCertChecks, uno detrás de
 * otro. Un fallo de las fuentes CT queda como 'unchecked' ("no comprobado"), que no es lo
 * mismo que 'none' (sin certificados vigentes). Modifica `lookalike` y lo devuelve.
 */
export async function checkLookalikeCerts(lookalike, { signal, now = Date.now() } = {}) {
    const picked = ((lookalike && lookalike.found) || []).filter(f => f.cert && f.cert.status === 'checking');
    for (const f of picked) {
        if (signal && signal.aborted) throw abortError();
        try {
            f.cert = lookalikeCertStatus(await getCertIssuances(f.domain, { signal, now }), now);
        } catch (e) {
            if (signal && signal.aborted) throw abortError();
            f.cert = { status: 'unchecked' };
        }
    }
    return lookalike;
}
