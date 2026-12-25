import { parseMTASTSPolicy, validateMTASTSPolicy, extractTxtValue, extractTxtChunks, parseDMARC } from './parsers.js';
import { getSettings, resolverChain, APP_SERVICE_URL } from './settings.js';
import { decodeDnsMessage } from './dnsWire.js';
import { isValidDomain, extractRootDomain, isSameOrSubdomain, abortError, isAbortError, swallow, timeoutSignal } from './utils.js';
import { treeWalkTargets, selectOrgDomain } from './dmarc.js';
import { lookalikeOwnershipReason, ownershipLinks, extractDmarcReportAddrs, extractVerificationTokens, isDeliverableMx } from './lookalike.js';
import { classifyMailSubdomain } from './mailSubdomains.js';

// ===== DNS Cache =====
const _dnsCache = new Map();
const DNS_CACHE_TTL = 5 * 60 * 1000; // 5 minutes
// Deduplicación de consultas en vuelo: si ya hay una petición idéntica pendiente,
// se reutiliza su promesa en vez de disparar otra a la red (un análisis pide, p. ej.,
// el TXT del ápex dos veces en paralelo desde getSPF y getAllTXT).
const _inflight = new Map();

export function clearDnsCache() {
    _dnsCache.clear();
    _inflight.clear();
    _servfailZones.clear();
    // NO se toca el semáforo: su contador es estado de transporte, no de caché. Ponerlo a
    // cero con peticiones vivas lo dejaría en negativo al liberarse y admitiría de más.
}

function _getCached(name, type) {
    const key = `${name}:${type}`;
    const cached = _dnsCache.get(key);
    if (cached && Date.now() - cached.ts < DNS_CACHE_TTL) return cached.data;
    if (cached) _dnsCache.delete(key);
    return null;
}

function _setCache(name, type, data) {
    const key = `${name}:${type}`;
    _dnsCache.set(key, { data, ts: Date.now() });
    // Prune old entries if cache grows too large
    if (_dnsCache.size > 500) {
        const now = Date.now();
        for (const [k, v] of _dnsCache) {
            if (now - v.ts > DNS_CACHE_TTL) _dnsCache.delete(k);
        }
    }
}

// Aviso de consola para un fallo que se degrada. Una cancelación no es un fallo: el
// análisis que la pidió ya no le importa a nadie, así que no se ensucia la consola.
// El error va siempre el último, como en las llamadas originales a console.warn.
function _warn(...args) {
    if (!isAbortError(args[args.length - 1])) console.warn(...args);
}

// ===== DNS Query with timeout and fallback =====
const DNS_TIMEOUT = 8000; // 8 seconds

// RCODEs concluyentes: 0 = NOERROR, 3 = NXDOMAIN ("no existe" es una respuesta
// válida). Cualquier otro Status (2 = SERVFAIL, 5 = REFUSED…) significa que el
// resolver NO pudo responder: tratarlo como "sin registros" produciría un falso
// diagnóstico (p. ej. "sin SPF/DMARC" en dominios con DNSSEC roto).
const DNS_CONCLUSIVE_STATUSES = [0, 3];
// RCODE 2 = SERVFAIL ("no he podido"), 5 = REFUSED ("no quiero"). La diferencia importa
// para el reintento: el primero suele ser un autoritativo saturado y a la segunda
// responde; el segundo es una negativa deliberada (política, RPZ, o una DNSBL que
// rechaza las consultas que le llegan vía resolver público — caso habitual en checkRBL)
// y volver a preguntar devuelve exactamente lo mismo.
const DNS_RCODE_SERVFAIL = 2;

// Un análisis completo dispara ~120 consultas DoH. Sin límite salían en picos de 40
// simultáneas, y los servidores autoritativos frágiles (medido en worldnic.com) responden
// SERVFAIL a una parte aleatoria de la ráfaga. El resolver público reenvía ese SERVFAIL y
// la consulta se pierde aunque el registro
// exista. Con un tope bajo POR ZONA, la misma zona responde a todo.
//
// El tope es por zona y no global porque lo que protege es a los autoritativos de UNA
// zona: los 80 candidatos de dominios parecidos, las DNSBL o Team Cymru son zonas
// distintas, y encolarlos detrás de las consultas del dominio auditado solo sumaba
// espera. El tope global queda como techo de conexiones.
const MAX_CONCURRENT_DNS = 16;
const MAX_CONCURRENT_PER_ZONE = 6;
// Lo de segundo plano (dominios parecidos, awareness, subdominios) nunca ocupa toda la
// piscina: siempre quedan huecos para el análisis que el usuario está esperando.
const MAX_CONCURRENT_LOW = 10;
// Espera antes del único reintento ante SERVFAIL. Corta a propósito: lo que se busca
// es dejar pasar el pico de la ráfaga, no esperar a que se recupere un servidor caído.
const SERVFAIL_RETRY_DELAY = 300;

// Zonas en las que un reintento YA falló: se deja de reintentar el resto de sus nombres
// durante un rato. El reintento existe para el tropiezo transitorio; contra una zona
// caída de verdad solo suma espera. Y suma en serie: el detector de awareness sondea 17
// selectores DKIM uno detrás de otro, así que sin este corte un dominio con el DNS roto
// se llevaba +5 s de reloj para no averiguar nada.
const SERVFAIL_ZONE_TTL = 30 * 1000;
const _servfailZones = new Map();

/** Zona de un nombre: la clave del tope por zona y de la memoria de zonas caídas. */
function _zoneOf(name) {
    return extractRootDomain(String(name).toLowerCase().replace(/\.$/, ''));
}

function _zoneIsKnownBroken(zone) {
    const ts = _servfailZones.get(zone);
    if (ts === undefined) return false;
    if (Date.now() - ts < SERVFAIL_ZONE_TTL) return true;
    _servfailZones.delete(zone);
    return false;
}

// ===== Cola de consultas =====
// INVARIANTE: un hueco solo envuelve la resolución de UNA consulta, nunca nada que espere
// a más DNS mientras lo retiene. `getSPFLookupTree` es recursiva y hace Promise.all sobre
// sus subárboles, todos de la misma zona: si un padre retuviera un hueco mientras espera a
// sus hijos, con la zona llena de padres nadie avanzaría (deadlock). Hoy todos los
// abanicos (árbol SPF, getSRV, getDANE, getIPAddresses, RBL en analysis.js) completan su
// queryDNS ANTES de lanzar la siguiente tanda, y el reintento suelta su hueco durante la
// espera, así que el invariante se cumple.
//
// Cada consulta pendiente es un TRABAJO: { key, zone, priority, controller, waiters,
// queued }. La cola es una sola lista; al quedar un hueco se despacha el primer trabajo
// 'high' cuya zona tenga sitio y, si no hay, el primer 'low'. Una zona llena no frena a
// las demás (no hay bloqueo en cabeza de cola).
let _dnsActive = 0;
let _lowActive = 0;
const _zoneActive = new Map();
const _dnsQueue = [];

function _canRun(job) {
    if ((_zoneActive.get(job.zone) || 0) >= MAX_CONCURRENT_PER_ZONE) return false;
    return job.priority === 'high' || _lowActive < MAX_CONCURRENT_LOW;
}

function _pump() {
    while (_dnsActive < MAX_CONCURRENT_DNS && _dnsQueue.length) {
        let idx = _dnsQueue.findIndex(w => w.job.priority === 'high' && _canRun(w.job));
        if (idx < 0) idx = _dnsQueue.findIndex(w => _canRun(w.job));
        if (idx < 0) return;
        const [waiter] = _dnsQueue.splice(idx, 1);
        waiter.job.queued = null;
        // El hueco recuerda lo que ocupó: la prioridad del trabajo puede subir mientras
        // está en vuelo, y al liberar hay que devolver exactamente lo que se tomó.
        const slot = { zone: waiter.job.zone, low: waiter.job.priority !== 'high' };
        _dnsActive++;
        if (slot.low) _lowActive++;
        _zoneActive.set(slot.zone, (_zoneActive.get(slot.zone) || 0) + 1);
        waiter.grant(slot);
    }
}

function _releaseDnsSlot(slot) {
    _dnsActive--;
    if (slot.low) _lowActive--;
    const left = (_zoneActive.get(slot.zone) || 1) - 1;
    if (left > 0) _zoneActive.set(slot.zone, left);
    else _zoneActive.delete(slot.zone);
    _pump();
}

function _acquireDnsSlot(job) {
    if (job.controller.signal.aborted) return Promise.reject(abortError());
    return new Promise((grant, deny) => {
        job.queued = { job, grant, deny };
        _dnsQueue.push(job.queued);
        _pump();
    });
}

/** Saca de la cola un trabajo que ya no espera nadie. Lo que está en vuelo, sigue. */
function _dequeue(job) {
    const waiter = job.queued;
    if (!waiter) return;
    const idx = _dnsQueue.indexOf(waiter);
    if (idx >= 0) _dnsQueue.splice(idx, 1);
    job.queued = null;
    waiter.deny(abortError());
}

/** Ejecuta `fn` ocupando un hueco de la piscina. Ver el invariante de arriba. */
async function _withDnsSlot(job, fn) {
    // Fuera del try a propósito: un trabajo cancelado en la cola nunca tuvo hueco, y no
    // debe liberar uno.
    const slot = await _acquireDnsSlot(job);
    try {
        return await fn();
    } finally {
        _releaseDnsSlot(slot);
    }
}

/** Espera que se corta si el trabajo se cancela. */
function _sleep(ms, signal) {
    return new Promise((resolve, reject) => {
        if (signal.aborted) {
            reject(abortError());
            return;
        }
        const onAbort = () => {
            clearTimeout(timer);
            reject(abortError());
        };
        const timer = setTimeout(() => {
            signal.removeEventListener('abort', onAbort);
            resolve();
        }, ms);
        signal.addEventListener('abort', onAbort, { once: true });
    });
}

async function _fetchDoH({ url, headers, wire }) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), DNS_TIMEOUT);
    try {
        const res = await fetch(url, { headers, signal: controller.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return wire ? decodeDnsMessage(await res.arrayBuffer()) : await res.json();
    } finally {
        clearTimeout(timeoutId);
    }
}

// Los valores que vienen del dominio auditado se pasan como ARGUMENTOS de console,
// nunca interpolados en el primer parámetro: ese es la cadena de formato de la consola
// y un dominio con un "%s" dentro descolocaría el resto del mensaje.
async function _resolveDNS(name, type) {
    // El orden (y si hay respaldo) lo decide el usuario en el panel de ajustes.
    const providers = resolverChain(name, type);

    let badStatus = null;
    let sawServfail = false;
    let servfails = 0;
    for (const provider of providers) {
        // Dos SERVFAIL de resolvers independientes ya dicen que la zona no responde: un
        // tercero no aporta nada y puede costar mucho. Quad9, con una zona rota, espera a
        // los autoritativos hasta agotar los 8 s del tiempo límite, y esa consulta (un PTR
        // de un MX, por ejemplo) retenía el resultado entero.
        if (servfails >= 2) break;
        let candidate;
        try {
            candidate = await _fetchDoH(provider);
        } catch (e) {
            console.warn('%s DoH failed for %s (%s)', provider.label, name, type, e);
            continue;
        }
        if (typeof candidate.Status === 'number' && !DNS_CONCLUSIVE_STATUSES.includes(candidate.Status)) {
            console.warn('%s DoH returned Status %s for %s (%s)', provider.label, candidate.Status, name, type);
            badStatus = candidate.Status;
            if (candidate.Status === DNS_RCODE_SERVFAIL) {
                sawServfail = true;
                servfails++;
            }
            continue;
        }
        // Respuesta concluyente: cachear y devolver. Las respuestas de error no
        // se cachean, para no fijar un fallo transitorio durante 5 minutos.
        _setCache(name, type, candidate);
        return candidate;
    }

    if (badStatus !== null) {
        const e = new Error(`DNS resolvers could not resolve ${name} (${type}): RCODE ${badStatus}`);
        e.code = 'servfail';
        e.rcode = badStatus;
        // Solo un SERVFAIL de verdad justifica reintentar (ver DNS_RCODE_SERVFAIL).
        e.retryable = sawServfail;
        throw e;
    }
    const e = new Error(`DNS queries failed for ${name} (${type})`);
    e.code = 'network';
    throw e;
}

/**
 * Resuelve una consulta ocupando un hueco de la piscina, con UN reintento ante SERVFAIL.
 *
 * Solo se reintenta el `servfail`: significa que un resolver SÍ contestó, pero que la zona
 * no pudo servir la respuesta — casi siempre porque el autoritativo se atragantó con la
 * ráfaga, y en la siguiente pasada responde. Un `network` es un fallo de conectividad de
 * este navegador; reintentarlo al instante solo añade latencia al mismo error.
 *
 * El reintento vuelve a la COLA en vez de retener su hueco durante la espera: retenerlo
 * desperdiciaría capacidad justo cuando la piscina está saturada, que es exactamente
 * cuando aparecen estos SERVFAIL. Y si mientras espera ya nadie quiere la respuesta, no
 * vuelve a pedirla.
 */
async function _resolveWithRetry(name, type, job) {
    try {
        return await _withDnsSlot(job, () => _resolveDNS(name, type));
    } catch (e) {
        // Con resolver propio no se reintenta: quien lo configura lo hace para que el
        // dominio auditado no salga de su infraestructura, no para doblarle el tráfico.
        if (e.code !== 'servfail' || !e.retryable || getSettings().resolver === 'custom') throw e;
        if (_zoneIsKnownBroken(job.zone)) throw e;
        // Lo de segundo plano es enumeración best-effort (dominios parecidos, sondas de
        // awareness): un nombre que no responde se cuenta como "sin resolver" y basta. Con
        // un dominio de TLD caído, el reintento doblaba una espera que ya era de segundos.
        if (job.priority !== 'high') throw e;
        await _sleep(SERVFAIL_RETRY_DELAY, job.controller.signal);
        try {
            return await _withDnsSlot(job, () => _resolveDNS(name, type));
        } catch (e2) {
            // Falló dos veces con espera de por medio: la zona no está tropezando, está
            // caída. Se anota para que el resto de nombres se rindan a la primera.
            if (e2.code === 'servfail') _servfailZones.set(job.zone, Date.now());
            throw e2;
        }
    }
}

/**
 * La promesa que recibe UN llamante de un trabajo compartido. Si su `signal` aborta,
 * se rechaza solo la suya; el trabajo se cancela cuando ya no queda nadie esperándolo.
 */
function _subscribe(job, signal) {
    job.waiters++;
    // Sin señal, el llamante no puede retirarse: el trabajo le pertenece hasta el final.
    if (!signal) return job.promise;
    return new Promise((resolve, reject) => {
        const onAbort = () => {
            reject(abortError());
            if (--job.waiters > 0) return;
            // Nadie más lo quiere: fuera de `_inflight` YA (una petición nueva del mismo
            // nombre no debe colgarse de un trabajo moribundo) y fuera de la cola.
            if (_inflight.get(job.key) === job) _inflight.delete(job.key);
            job.controller.abort();
        };
        signal.addEventListener('abort', onAbort, { once: true });
        job.promise.then(
            (v) => { signal.removeEventListener('abort', onAbort); resolve(v); },
            (e) => { signal.removeEventListener('abort', onAbort); reject(e); }
        );
    });
}

/**
 * Consulta DNS por DoH, con caché, deduplicación en vuelo y cola.
 *
 * - `signal`: cancela la consulta para ESTE llamante (rechaza con `code: 'aborted'`).
 *   Si era el último interesado, la consulta sale de la cola sin llegar a pedirse; la
 *   que ya está en vuelo termina y se cachea.
 * - `priority`: 'high' (por defecto, lo que el usuario está esperando) o 'low' (segundo
 *   plano). Si una consulta 'high' coincide con una 'low' ya pendiente, la sube.
 *
 * @param {string} name
 * @param {string} type
 * @param {{ signal?: AbortSignal, priority?: 'high'|'low' }} [opts]
 */
export async function queryDNS(name, type, opts = {}) {
    const { signal, priority = 'high' } = opts;
    if (signal && signal.aborted) throw abortError();
    // Check cache first. Los aciertos de caché y de deduplicación salen ANTES de la cola:
    // no cuestan red, así que encolarlos solo añadiría latencia.
    const cached = _getCached(name, type);
    if (cached) return cached;

    // Reutiliza una consulta idéntica ya en vuelo (evita duplicados concurrentes).
    const key = `${name}:${type}`;
    let job = _inflight.get(key);
    if (job) {
        if (priority === 'high') job.priority = 'high';
    } else {
        job = { key, zone: _zoneOf(name), priority, controller: new AbortController(), waiters: 0, queued: null };
        job.controller.signal.addEventListener('abort', () => _dequeue(job), { once: true });
        job.promise = _resolveWithRetry(name, type, job).finally(() => {
            if (_inflight.get(key) === job) _inflight.delete(key);
        });
        // Si todos sus llamantes se retiran, nadie escucha ya este rechazo.
        job.promise.catch(swallow);
        _inflight.set(key, job);
    }
    return _subscribe(job, signal);
}

// DoH RCODE: 0 = NOERROR, 3 = NXDOMAIN (dominio inexistente).
// Devuelve false solo si el resolver confirma NXDOMAIN en el ápex del dominio.
export async function checkDomainExists(domain, opts = {}) {
    const data = await queryDNS(domain, 'NS', opts);
    if (data && typeof data.Status === 'number' && data.Status === 3) return false;
    return true;
}

export async function getMX(domain, opts = {}) {
    return _parseMxAnswer(await queryDNS(domain, 'MX', opts));
}

// Respuesta DoH de un MX → hosts ordenados por prioridad (con .nullMx si es Null MX).
// Compartido por getMX y checkLookalikes.
function _minTtl(answers, type) {
    let min = null;
    for (const a of answers || []) {
        if (type !== undefined && a.type !== undefined && a.type !== type) continue;
        if (typeof a.TTL === 'number' && Number.isFinite(a.TTL) && a.TTL >= 0) {
            min = min === null ? a.TTL : Math.min(min, a.TTL);
        }
    }
    return min;
}

function _parseMxAnswer(data) {
    const empty = [];
    if (!data.Answer) return empty;
    const raw = data.Answer
        .filter(a => a.type === 15 && a.data)
        .map(a => {
            const parts = a.data.trim().split(/\s+/);
            if (parts.length < 2) return null;
            return {
                priority: parseInt(parts[0], 10),
                host: parts[1].replace(/\.$/, ''),
                ...(typeof a.TTL === 'number' ? { ttl: a.TTL } : {})
            };
        })
        .filter(Boolean);

    // Null MX (RFC 7505): un único registro "0 ." (host vacío tras quitar el punto)
    // declara explícitamente que el dominio NO recibe correo. Devolvemos un array
    // vacío marcado con .nullMx para que el análisis lo reconozca como configuración
    // correcta (dominios aparcados) en vez de auditar hosts vacíos.
    const nullMx = raw.length > 0 && raw.every(r => r.priority === 0 && r.host === '');
    const hosts = raw.filter(r => r.host !== '').sort((a, b) => a.priority - b.priority);
    if (nullMx) {
        hosts.nullMx = true;
    }
    const ttl = _minTtl(data.Answer, 15);
    if (ttl !== null) Object.defineProperty(hosts, 'ttl', { value: ttl });
    return hosts;
}

// RFC 7208 §4.5: la versión SPF es insensible a mayúsculas (`v=spf1` o `V=SPF1`) y debe
// terminar en espacio o fin de cadena (`v=spf10` no es un registro SPF).
const SPF_RECORD_RE = /^v=spf1(?:\s|$)/i;
const _utf8Encoder = new TextEncoder();

export function isSpfRecord(txt) {
    return SPF_RECORD_RE.test(String(txt || '').trim());
}

export async function getSPF(domain, opts = {}) {
    const data = await queryDNS(domain, 'TXT', opts);
    if (!data.Answer) return { record: null, records: [], multiple: false };
    const records = [];
    const spfAnswers = [];
    let maxChunkBytes = null;
    for (const a of data.Answer) {
        if ((a.type === undefined || a.type === 16) && a.data) {
            const chunks = extractTxtChunks(a.data);
            const txt = chunks.join('');
            if (isSpfRecord(txt)) {
                spfAnswers.push(a);
                if (records.length === 0) {
                    maxChunkBytes = chunks.reduce((max, c) => Math.max(max, _utf8Encoder.encode(c).length), 0);
                }
                records.push(txt);
            }
        }
    }
    const uniqueRecords = [...new Set(records)];
    const ttl = _minTtl(spfAnswers);
    return {
        record: uniqueRecords[0] || null,
        records: uniqueRecords,
        multiple: uniqueRecords.length > 1,
        ...(maxChunkBytes !== null ? { maxChunkBytes } : {}),
        ...(ttl !== null ? { ttl } : {})
    };
}

// Un registro DMARC empieza por la etiqueta v con el valor exacto DMARC1 (sensible a
// mayúsculas), y la ABNF admite espacios alrededor del "=" (RFC 9989 §4.7 y §4.8). Con
// startsWith('v=DMARC1') un `v = DMARC1;` válido se tomaba por "sin DMARC", y un
// `v=DMARC10` se colaba como si lo fuera.
const DMARC_RECORD_RE = /^v\s*=\s*DMARC1\s*(;|$)/;

export function isDmarcRecord(txt) {
    return DMARC_RECORD_RE.test(String(txt || ''));
}

export async function getDMARC(domain, opts = {}) {
    const data = await queryDNS(`_dmarc.${domain}`, 'TXT', opts);
    if (!data.Answer) return { record: null, records: [], multiple: false };
    const records = [];
    const dmarcAnswers = [];
    for (const a of data.Answer) {
        if ((a.type === undefined || a.type === 16) && a.data) {
            const txt = extractTxtValue(a.data);
            if (isDmarcRecord(txt)) {
                dmarcAnswers.push(a);
                records.push(txt);
            }
        }
    }
    const uniqueRecords = [...new Set(records)];
    const ttl = _minTtl(dmarcAnswers);
    return {
        record: uniqueRecords[0] || null,
        records: uniqueRecords,
        multiple: uniqueRecords.length > 1,
        ...(ttl !== null ? { ttl } : {})
    };
}

const psdOf = (record) => {
    const psd = (parseDMARC(record) || {}).psd;
    return psd === 'y' || psd === 'n' ? psd : null;
};

/**
 * Descubre la política DMARC aplicable y el Dominio Organizativo con el DNS Tree Walk de
 * RFC 9989 §4.10, que sustituye a la Public Suffix List de RFC 7489. Se hace entero por
 * DoH —sin backend y sin una PSL embebida que envejecería— y sobre queryDNS, así que
 * hereda caché, deduplicación, semáforo y reintento.
 *
 * - Política (§4.10.1): la del propio dominio si publica UN registro válido; si no, la de
 *   su dominio organizativo; si no, la de su sufijo público (PSD).
 * - Varios registros en un mismo nombre se descartan todos (§4.10, paso 2).
 * - Un fallo de DNS en un ANCESTRO no se lee como "no hay registro": deja `incomplete`.
 *   El fallo en el propio dominio sí se propaga, como antes, para marcar DMARC como no
 *   disponible en vez de "sin DMARC".
 *
 * En un dominio organizativo típico cuesta una consulta más (`_dmarc.<tld>`), cacheada.
 *
 * @returns {Promise<{record, records, multiple, policyDomain, source, orgDomain,
 *   inherited, inheritedFrom, walked, incomplete}>}
 */
export async function discoverDmarcPolicy(domain, opts = {}) {
    const start = String(domain || '').toLowerCase().replace(/\.$/, '');
    const own = await getDMARC(start, opts);
    const found = [];
    const walked = [{ name: start, status: own.multiple ? 'multiple' : (own.record ? 'record' : 'none') }];
    if (own.record && !own.multiple) found.push({ name: start, record: own.record, psd: psdOf(own.record), ttl: own.ttl });

    let incomplete = false;
    const stopsHere = (entry) => !!entry && (entry.psd === 'y' || entry.psd === 'n');
    if (!stopsHere(found[0])) {
        const targets = treeWalkTargets(start);
        // Se lanzan en paralelo (son como mucho 7 y la piscina de 6 las ordena), pero se
        // INTERPRETAN en orden: lo que haya por encima de un psd=n/psd=y no cuenta.
        const answers = await Promise.allSettled(targets.map(t => getDMARC(t, opts)));
        for (let i = 0; i < targets.length; i++) {
            const a = answers[i];
            if (a.status === 'rejected') {
                incomplete = true;
                walked.push({ name: targets[i], status: 'error' });
                continue;
            }
            const r = a.value;
            walked.push({ name: targets[i], status: r.multiple ? 'multiple' : (r.record ? 'record' : 'none') });
            if (r.record && !r.multiple) {
                const entry = { name: targets[i], record: r.record, psd: psdOf(r.record), ttl: r.ttl };
                found.push(entry);
                if (stopsHere(entry)) break;
            }
        }
    }

    const orgDomain = selectOrgDomain(found, start);
    let applied = null;
    let source = null;
    if (own.record && !own.multiple) {
        applied = found[0];
        source = 'author';
    } else {
        applied = found.find(f => f.name === orgDomain && f.name !== start) || null;
        if (applied) {
            source = 'org';
        } else {
            applied = found.find(f => f.psd === 'y' && f.name !== start) || null;
            if (applied) source = 'psd';
        }
    }

    const inherited = source === 'org' || source === 'psd';
    const appliedTtl = applied && typeof applied.ttl === 'number'
        ? applied.ttl
        : (typeof own.ttl === 'number' ? own.ttl : undefined);
    return {
        record: applied ? applied.record : null,
        // Para pintar: los registros en conflicto del propio dominio, o el aplicado.
        records: own.multiple ? own.records : (applied ? [applied.record] : []),
        multiple: own.multiple,
        policyDomain: applied ? applied.name : null,
        source,
        orgDomain,
        inherited,
        inheritedFrom: inherited ? applied.name : null,
        walked,
        incomplete,
        ...(appliedTtl !== undefined ? { ttl: appliedTtl } : {})
    };
}


export const COMMON_DKIM_SELECTORS = ['google', 'default', 's1', 's2', 'k1', 'k2', 'm1', 'mail', 'selector1', 'selector2'];

/**
 * ¿Es un registro de clave DKIM? `v=` es OPCIONAL (RFC 6376 §3.6.1): muchas claves se
 * publican como `k=rsa; p=…` a secas, y exigir `v=DKIM1` las daba por inexistentes. Si
 * `v=` aparece, debe ser la primera etiqueta y valer DKIM1; si no, basta con una lista
 * de etiquetas que declare `p=` (la clave pública, vacía si está revocada).
 */
export function isDkimKeyRecord(txt) {
    const s = String(txt || '').trim();
    if (/^v\s*=/i.test(s)) return /^v\s*=\s*DKIM1\s*(;|$)/.test(s);
    return /(^|;)\s*p\s*=/i.test(s);
}

export function discoverDKIMSelectors(spfRaw) {
    if (!spfRaw) return [];
    const selectors = [];
    const lower = spfRaw.toLowerCase();

    if (lower.includes('_spf.google.com') || lower.includes('google.com')) {
        selectors.push('google');
    }
    if (lower.includes('outlook.com') || lower.includes('spf.protection.outlook.com')) {
        selectors.push('selector1', 'selector2');
    }
    if (lower.includes('mandrillapp.com')) {
        selectors.push('mandrill');
    }
    if (lower.includes('mcsv.net')) {
        selectors.push('k1', 'k2', 'k3');
    }
    if (lower.includes('sendgrid.net')) {
        selectors.push('smtp', 's1', 's2', 'k1');
    }
    if (lower.includes('mailgun.org')) {
        selectors.push('mg', 'k1', 'pic');
    }
    if (lower.includes('mktomail.com')) {
        selectors.push('m1');
    }
    if (lower.includes('hubspotemail.net') || lower.includes('hubspot.com')) {
        selectors.push('hs1', 'hs2');
    }
    if (lower.includes('salesforce.com')) {
        selectors.push('salesforce');
    }
    if (lower.includes('zoho.com') || lower.includes('zoho.eu')) {
        selectors.push('zmail');
    }

    return [...new Set(selectors)];
}

// `customSelector` acepta un selector suelto o una lista (el campo de la UI admite
// varios separados por coma). Si se indica alguno, se consulta SOLO esa lista: es una
// elección explícita del usuario, no un complemento a la detección best-effort.
export async function getDKIM(domain, customSelector = null, spfRaw = null, icesSelectors = [], opts = {}) {
    const custom = (Array.isArray(customSelector) ? customSelector : [customSelector]).filter(Boolean);
    let selectors = custom.length > 0 ? [...new Set(custom)] : COMMON_DKIM_SELECTORS;
    if (custom.length === 0 && spfRaw) {
        const discovered = discoverDKIMSelectors(spfRaw);
        selectors = [...new Set([...discovered, ...COMMON_DKIM_SELECTORS, ...icesSelectors])];
    } else if (custom.length === 0 && icesSelectors.length > 0) {
        selectors = [...new Set([...COMMON_DKIM_SELECTORS, ...icesSelectors])];
    }
    const results = [];
    const errors = [];
    const promises = selectors.map(async (selector) => {
        try {
            const data = await queryDNS(`${selector}._domainkey.${domain}`, 'TXT', opts);
            if (data && data.Answer) {
                const cnameAnswer = data.Answer.find(a => a.type === 5 && a.data);
                const cname = cnameAnswer ? String(cnameAnswer.data).replace(/\.$/, '').toLowerCase() : null;
                for (const a of data.Answer) {
                    // Solo los TXT: en una cadena CNAME el destino también viene en Answer.
                    if (a.type !== undefined && a.type !== 16) continue;
                    const txt = extractTxtValue(a.data);
                    if (isDkimKeyRecord(txt)) {
                        const ttlObj = typeof a.TTL === 'number' ? { ttl: a.TTL } : {};
                        results.push(cname ? { selector, record: txt, cname, ...ttlObj } : { selector, record: txt, ...ttlObj });
                    }
                }
            }
        } catch (e) {
            // `code` distingue "la zona del dominio auditado no responde" (servfail) de
            // "falló la conectividad de este navegador" (network). La UI dice cosas muy
            // distintas en cada caso: lo primero es un dato sobre el dominio, lo segundo
            // un problema nuestro.
            errors.push({ selector, error: e.message, code: e.code || 'network' });
        }
    });
    await Promise.allSettled(promises);
    // `attempted` permite decir "N de M sin comprobar": sin el total, un "9 selectores
    // fallaron" no dice si el sondeo fue casi completo o casi inútil.
    return { records: results, errors, attempted: selectors.length };
}

export async function getBIMI(domain, opts = {}) {
    try {
        const data = await queryDNS(`default._bimi.${domain}`, 'TXT', opts);
        if (data && data.Answer) {
            for (const a of data.Answer) {
                const txt = extractTxtValue(a.data);
                if (txt.startsWith('v=BIMI1')) {
                    // Parseo por etiquetas: un `l=;` VACÍO no es lo mismo que ausente
                    // (declara explícitamente que el dominio declina participar en BIMI),
                    // y la regex anterior no podía distinguirlos.
                    const tags = {};
                    for (const part of txt.split(';')) {
                        const eq = part.indexOf('=');
                        if (eq > 0) tags[part.substring(0, eq).trim().toLowerCase()] = part.substring(eq + 1).trim();
                    }
                    const logo = tags.l || null;
                    // a= es el certificado VMC/CMC. Sin él, Gmail y Apple Mail no
                    // muestran el logo aunque el SVG sea correcto.
                    const vmc = tags.a || null;
                    const isHttps = (u) => /^https:\/\//i.test(String(u || ''));
                    return {
                        record: txt,
                        logo,
                        vmc,
                        declined: tags.l === '',
                        logoInsecure: !!logo && !isHttps(logo),
                        vmcInsecure: !!vmc && !isHttps(vmc),
                        ...(typeof a.TTL === 'number' ? { ttl: a.TTL } : {})
                    };
                }
            }
        }
    } catch (e) {
        return { error: e.message };
    }
    return null;
}

// Mecanismos SPF con máscara CIDR opcional (RFC 7208 §5.3/§5.6). Cada uno consume
// un lookup DNS. Acepta a, mx, ptr con :dominio y /IPv4-cidr y //IPv6-cidr.
const SPF_LOOKUP_MECH = /^(a|mx|ptr)(:[^/\s]+)?(\/\d{1,2})?(\/\/\d{1,3})?$/;

// Tope de mecanismos hoja (a/mx/exists) que se resuelven de verdad para detectar
// "void lookups" (RFC 7208 §4.6.4: más de 2 consultas vacías ⇒ PermError). Cada sonda
// es una consulta DNS extra; la caché y la deduplicación en vuelo amortizan las
// repetidas, pero el tope evita que un SPF patológico dispare cientos de peticiones.
const SPF_VOID_PROBE_BUDGET = 20;
const SPF_VOID_PROBE_TYPES = new Set(['a', 'mx', 'exists']);

// ¿La consulta de este mecanismo es "void"? (NXDOMAIN o cero respuestas)
// Devuelve true | false | null (null = no se pudo determinar, no se cuenta).
async function _probeVoidLookup(type, target, opts = {}) {
    // Quita la máscara CIDR (`a:example.com/24`) antes de consultar.
    const name = String(target).split('/')[0].replace(/\.$/, '');
    // Los macros SPF (`%{i}`, `%{d}`, …) dependen del contexto SMTP en tiempo de entrega:
    // consultarlos literalmente devolvería NXDOMAIN y falsos positivos de void lookup.
    if (!name || name === '(self)' || name.includes('%{')) return null;
    const answersOf = async (qtype) => {
        const data = await queryDNS(name, qtype, opts);
        if (data && data.Status === 3) return 0; // NXDOMAIN
        return ((data && data.Answer) || []).length;
    };
    try {
        if (type === 'mx') return (await answersOf('MX')) === 0;
        // `a` resuelve A y AAAA: solo es void si NINGUNA devuelve datos.
        // `exists:` se evalúa siempre contra A (RFC 7208 §5.7).
        const a = await answersOf('A');
        if (a > 0) return false;
        if (type === 'exists') return true;
        const aaaa = await answersOf('AAAA');
        return aaaa === 0;
    } catch {
        return null;
    }
}

// `ctx` se comparte por todo el árbol: el presupuesto de sondas y, si los hay, la señal de
// cancelación y la prioridad de las consultas (`{ signal, priority }`).
export async function getSPFLookupTree(domain, path = new Set(), depth = 0, ctx = {}) {
    ctx.probeBudget ??= SPF_VOID_PROBE_BUDGET;
    const dnsOpts = { signal: ctx.signal, priority: ctx.priority };
    // node.error es un CÓDIGO neutral de idioma ('depth_exceeded' | 'loop' |
    // 'query_failed' | 'no_spf_record'). node.errorDetail contiene el mensaje
    // técnico original (si aplica).
    const node = { domain, lookups: 0, children: [], error: null, errorDetail: null, record: null };
    if (depth > 10) {
        node.error = 'depth_exceeded';
        return node;
    }
    // Bucle real = el dominio aparece en su propia cadena de ANTEPASADOS. Un include
    // repetido entre ramas hermanas (p. ej. dos includes que a su vez incluyen
    // _spf.google.com) NO es un bucle: cada rama recibe su propia copia del path.
    if (path.has(domain)) {
        node.error = 'loop';
        return node;
    }
    const childPath = new Set([...path, domain]);

    try {
        const spfData = await getSPF(domain, dnsOpts);
        const spf = spfData.record;
        if (!spf) {
            // Un include:/redirect= cuyo destino NO publica SPF es un PermError en la
            // evaluación real (RFC 7208 §5.2): el mecanismo no puede resolverse y toda
            // la comprobación falla. En el ápex (depth 0) significa simplemente que el
            // dominio no tiene SPF, que ya se informa por otra vía.
            if (depth > 0) node.error = 'no_spf_record';
            return node;
        }
        node.record = spf;

        // Primera pasada: contabiliza mecanismos hoja y recoge include/redirect.
        // Con un mecanismo `all` en el registro, `redirect=` se IGNORA (RFC 7208 §6.1): no
        // se evalúa, así que ni cuenta como lookup ni aporta su árbol.
        const tokens = spf.split(/\s+/).filter(Boolean);
        const hasAll = tokens.some(tok => /^[+\-~?]?all$/i.test(tok));
        const nested = [];
        for (const token of tokens) {
            let t = token.toLowerCase();
            if (/^[+\-~?]/.test(t)) t = t.substring(1);

            if (t.startsWith('include:')) {
                node.lookups++;
                const target = t.substring(8);
                if (target.includes('%{')) {
                    node.children.push({ type: 'include', target, macro: true });
                } else {
                    nested.push({ type: 'include', target });
                }
            } else if (t.startsWith('redirect=')) {
                if (hasAll) continue;
                node.lookups++;
                const target = t.substring(9);
                if (target.includes('%{')) {
                    node.children.push({ type: 'redirect', target, macro: true });
                } else {
                    nested.push({ type: 'redirect', target });
                }
            } else if (t.startsWith('exists:')) {
                node.lookups++;
                const target = t.substring(7);
                node.children.push(target.includes('%{') ? { type: 'exists', target, macro: true } : { type: 'exists', target });
            } else if (SPF_LOOKUP_MECH.test(t)) {
                node.lookups++;
                const mech = t.split(/[:/]/)[0];
                const target = t.includes(':') ? t.substring(t.indexOf(':') + 1) : '(self)';
                node.children.push(target.includes('%{') ? { type: mech, target, macro: true } : { type: mech, target });
            }
        }

        // Sondeo de void lookups: resuelve los mecanismos hoja de este nivel para saber
        // cuáles devuelven NXDOMAIN o cero respuestas, solo mientras quede presupuesto
        // compartido con el resto del árbol. El presupuesto se reparte AQUÍ, de forma
        // síncrona y antes de bajar a los hijos: cada nivel toma su parte antes que su
        // descendencia, así que el reparto no depende de qué respuesta llegue antes.
        const probes = node.children.filter(c => SPF_VOID_PROBE_TYPES.has(c.type) && c.target !== '(self)' && !c.macro);
        const budgeted = probes.slice(0, Math.max(0, ctx.probeBudget));
        ctx.probeBudget -= budgeted.length;
        const probing = Promise.all(budgeted.map(async (child) => {
            const isVoid = await _probeVoidLookup(child.type, child.target, dnsOpts);
            if (isVoid !== null) child.void = isVoid;
        }));

        // Los include/redirect del nivel se resuelven EN PARALELO entre sí y con las
        // sondas: no dependen de ellas. Los subárboles se añaden después, en el orden del
        // registro.
        const [, subtrees] = await Promise.all([
            probing,
            Promise.all(nested.map(n => getSPFLookupTree(n.target, childPath, depth + 1, ctx)))
        ]);
        subtrees.forEach((child, i) => {
            node.children.push({ type: nested[i].type, target: nested[i].target, tree: child });
            node.lookups += child.lookups;
        });
    } catch (e) {
        node.error = 'query_failed';
        node.errorDetail = e.message;
    }

    return node;
}

/**
 * Comprueba si una IP pertenece a un rango privado, loopback, CGNAT o link-local no enrutable en Internet.
 * @param {string} ip
 * @returns {boolean}
 */
export function isNonRoutableIp(ip) {
    if (typeof ip !== 'string' || !ip) return false;
    const clean = ip.trim().toLowerCase();
    if (clean.includes(':')) {
        return clean === '::1' || clean === '::' || clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80:');
    }
    const parts = clean.split('.').map(Number);
    if (parts.length !== 4 || parts.some(Number.isNaN)) return false;
    const [a, b] = parts;
    return (
        a === 0 ||
        a === 10 ||
        a === 127 ||
        (a === 100 && b >= 64 && b <= 127) ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168)
    );
}

/**
 * Resuelve IPs (A y AAAA) y detecta si un host (p. ej. MX) es un CNAME, no resuelve o usa IPs privadas.
 * Reutiliza las mismas consultas A/AAAA que `getIPAddresses`, sin tráfico adicional.
 * @param {string} host
 * @param {object} [opts]
 * @returns {Promise<{ ips: string[], cname: string|null, unresolved: boolean, hasPrivateIp: boolean }>}
 */
export async function getHostNetworkInfo(host, opts = {}) {
    const ips = [];
    let cname = null;
    let failed = false;
    try {
        const [aData, aaaaData] = await Promise.all([
            queryDNS(host, 'A', opts).catch(() => null),
            queryDNS(host, 'AAAA', opts).catch(() => null)
        ]);
        if (!aData && !aaaaData) {
            failed = true;
        } else {
            for (const res of [aData, aaaaData]) {
                if (!res || !res.Answer) continue;
                for (const a of res.Answer) {
                    if (a.type === 5 && a.data && !cname) {
                        cname = String(a.data).replace(/\.$/, '').toLowerCase();
                    }
                    if ((a.type === 1 || a.type === 28) && a.data) {
                        ips.push(a.data);
                    }
                }
            }
        }
    } catch (e) {
        failed = true;
        _warn('Failed to resolve IPs for %s', host, e);
    }
    const uniqueIps = [...new Set(ips)];
    const validHost = typeof host === 'string' && host !== '' && host !== '.';
    return {
        ips: uniqueIps,
        cname,
        unresolved: !failed && validHost && uniqueIps.length === 0 && !cname,
        hasPrivateIp: uniqueIps.some(isNonRoutableIp)
    };
}

// Resuelve todas las IPs (IPv4 e IPv6) de un host.
export async function getIPAddresses(host, opts = {}) {
    const info = await getHostNetworkInfo(host, opts);
    return info.ips;
}

// Compat: devuelve la primera IP (preferentemente IPv4).
export async function getIPAddress(host, opts = {}) {
    const ips = await getIPAddresses(host, opts);
    return ips[0] || null;
}

/**
 * Invierte una IP al formato que exigen las consultas por IP: RBL, PTR (in-addr.arpa
 * / ip6.arpa) y el mapeo IP→ASN de Team Cymru. IPv4 se invierte por octetos; IPv6, por
 * nibbles. Devuelve null si la dirección no se puede interpretar.
 */
export function reverseIpForDns(ip) {
    if (typeof ip !== 'string' || !ip) return null;
    if (ip.includes(':')) return expandIPv6ForRbl(ip);
    const octets = ip.split('.');
    if (octets.length !== 4 || !octets.every(o => /^\d{1,3}$/.test(o) && Number(o) <= 255)) return null;
    return octets.reverse().join('.');
}

// Expande una dirección IPv6 a sus 32 nibbles en orden inverso (formato de query RBL/PTR).
function expandIPv6ForRbl(ip) {
    // Manejar la abreviatura "::"
    const [head, tail] = ip.split('::');
    const headGroups = head ? head.split(':').filter(Boolean) : [];
    const tailGroups = tail ? tail.split(':').filter(Boolean) : [];
    const missing = 8 - (headGroups.length + tailGroups.length);
    if (missing < 0) return null;
    const groups = [...headGroups, ...Array(ip.includes('::') ? missing : 0).fill('0'), ...tailGroups];
    if (groups.length !== 8) return null;
    // Cada grupo a 4 hex chars
    const fullHex = groups.map(g => g.padStart(4, '0')).join('');
    if (fullHex.length !== 32) return null;
    return fullHex.split('').reverse().join('.');
}

// Comprueba una IP contra una DNSBL.
// status: 'listed' | 'clean' | 'error'
//   - 'listed'  : respuesta 127.0.0.x (la IP está en la lista)
//   - 'clean'   : NXDOMAIN / sin respuesta (no listada)
//   - 'error'   : 127.255.255.x (resolver público bloqueado/cuota) o fallo de red →
//                 resultado NO concluyente. Muchas DNSBL (Spamhaus, SpamCop…) rechazan
//                 las consultas que llegan vía resolvers DoH públicos (Google/Cloudflare),
//                 por lo que estas comprobaciones son best-effort.
export async function checkRBL(ip, rblHost, opts = {}) {
    try {
        const reversed = reverseIpForDns(ip);
        if (!reversed) return { status: 'error', listed: false, rbl: rblHost };
        const queryName = `${reversed}.${rblHost}`;
        const data = await queryDNS(queryName, 'A', opts);
        if (data && data.Answer && data.Answer.length > 0) {
            const codes = data.Answer.filter(a => a.type === 1 && a.data).map(a => a.data);
            // 127.255.255.x ⇒ código de error de la DNSBL (consulta rechazada / cuota / resolver público)
            if (codes.length && codes.every(c => c.startsWith('127.255.255.'))) {
                return { status: 'error', listed: false, rbl: rblHost, details: codes[0] };
            }
            const listedCode = codes.find(c => c.startsWith('127.') && !c.startsWith('127.255.255.'));
            if (listedCode) {
                return { status: 'listed', listed: true, rbl: rblHost, details: listedCode };
            }
            // Respuesta presente pero fuera de 127.0.0.0/8 ⇒ no concluyente
            return { status: 'error', listed: false, rbl: rblHost, details: codes[0] || null };
        }
    } catch (e) {
        // Fallo de red ⇒ no concluyente (NXDOMAIN no lanza: se trata como 'clean' abajo)
        return { status: 'error', listed: false, rbl: rblHost };
    }
    return { status: 'clean', listed: false, rbl: rblHost };
}

// ===== NEW: Advanced DNS queries for ICES detection =====

export async function getAllTXT(domain, opts = {}) {
    try {
        const data = await queryDNS(domain, 'TXT', opts);
        if (!data.Answer) return [];
        return data.Answer
            .filter(a => a.type === 16)
            .map(a => extractTxtValue(a.data));
    } catch (e) {
        _warn('Failed to get all TXT for %s', domain, e);
        return [];
    }
}

// `opts.direct` = false salta la petición directa desde el navegador (que deja la IP del
// auditor y el Origin de la app en los registros del dominio auditado) y va directamente
// al proxy, si está permitido.
export async function fetchMTASTSPolicyFile(domain, opts = {}) {
    const direct = opts.direct !== false;
    const { signal } = opts;
    // La URL se construye con el dominio auditado, que es justo lo que hace esta
    // comprobación. Aun así se valida AQUÍ, en el punto del fetch: la función es
    // exportada y no debe depender de que quien la llame haya validado antes.
    if (!isValidDomain(domain)) {
        return {
            url: null, httpStatus: null, fetchOk: false, body: null, parsed: null,
            mode: null, valid: false,
            error: 'Invalid domain', validationReason: 'invalid_domain'
        };
    }
    const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
    const base = {
        url,
        httpStatus: null,
        fetchOk: false,
        body: null,
        parsed: null,
        mode: null,
        valid: false,
        error: null,
        validationReason: null
    };

    let res;
    let body;
    let usedUrl = url;

    // Un redirect en el endpoint de política es motivo de fallo (RFC 8461 §3.3):
    // los MTA reales NO siguen 3xx al obtener mta-sts.txt.
    const redirectFail = (httpStatus) => ({
        ...base,
        httpStatus: httpStatus || null,
        error: 'Policy endpoint returned a redirect (RFC 8461 §3.3 forbids following it)',
        validationReason: 'redirect_not_allowed'
    });

    try {
        if (!direct) throw new Error('Direct fetch disabled in settings');
        const timeout = timeoutSignal(8000, signal);
        // redirect:'manual' expone el 3xx como respuesta opaca en vez de seguirlo.
        try {
            res = await fetch(url, {
                method: 'GET',
                cache: 'no-store',
                redirect: 'manual',
                referrerPolicy: 'no-referrer',
                signal: timeout.signal
            });
        } finally {
            timeout.done();
        }
        if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
            return redirectFail(res.status);
        }
        body = await res.text();
    } catch (e) {
        // El proxy CORS público es OPT-IN: manda el dominio auditado a un tercero.
        // Sin él, la política simplemente queda sin evaluar (no penaliza la nota).
        if (!getSettings().allowCorsProxy) {
            return {
                ...base,
                error: e.name === 'AbortError'
                    ? 'Policy fetch timed out'
                    : 'Direct fetch failed (CORS/Network) and the public CORS proxy is disabled in settings',
                validationReason: 'fetch_failed'
            };
        }
        if (direct) console.warn('Direct fetch for MTA-STS failed (likely CORS or network error). Trying proxy fallback.', e);
        try {
            const proxyUrl = `https://api.allorigins.win/get?url=${encodeURIComponent(url)}`;
            const timeout = timeoutSignal(8000, signal);
            let proxyRes;
            try {
                proxyRes = await fetch(proxyUrl, { signal: timeout.signal });
            } finally {
                timeout.done();
            }
            if (!proxyRes.ok) throw new Error(`Proxy HTTP error: ${proxyRes.status}`);
            const data = await proxyRes.json();
            if (!data || !data.contents) throw new Error(`Empty contents from proxy`);
            // Usa el código HTTP REAL del origen (allorigins lo expone en status.http_code)
            // en vez de asumir 200: una política inexistente (404) o redirigida no debe
            // reportarse como obtenida con éxito.
            const httpCode = data.status && typeof data.status.http_code === 'number' ? data.status.http_code : 200;
            if (httpCode >= 300 && httpCode < 400) return redirectFail(httpCode);
            if (httpCode < 200 || httpCode >= 400) {
                return { ...base, httpStatus: httpCode, error: `Policy endpoint returned HTTP ${httpCode}`, validationReason: 'fetch_failed' };
            }
            body = data.contents;
            res = { ok: true, status: httpCode };
            usedUrl = `${url} (via CORS proxy)`;
        } catch (proxyErr) {
            const message = e.name === 'AbortError' || proxyErr.name === 'AbortError'
                ? 'Policy fetch timed out'
                : `Direct fetch failed (CORS/Network) and CORS proxy fallback failed: ${proxyErr.message}`;
            return {
                ...base,
                error: message,
                validationReason: 'fetch_failed'
            };
        }
    }

    try {
        const parsed = parseMTASTSPolicy(body);
        const mode = parsed?.mode ? String(parsed.mode).toLowerCase() : null;
        const policyFetch = {
            url: usedUrl,
            httpStatus: res.status,
            fetchOk: res.ok,
            body,
            parsed,
            mode,
            error: null
        };
        const validation = validateMTASTSPolicy(policyFetch);
        return {
            ...policyFetch,
            valid: validation.valid,
            validationReason: validation.reason
        };
    } catch (parseErr) {
        return {
            ...base,
            url: usedUrl,
            error: `Failed to parse policy: ${parseErr.message}`,
            validationReason: 'parse_error'
        };
    }
}

/**
 * ¿Resuelve `host` a alguna dirección? Solo por DoH: no toca el host.
 * @returns {Promise<'ok'|'missing'|'unknown'>} 'unknown' = no se pudo consultar
 */
async function probeHostResolves(host, opts = {}) {
    // A y AAAA a la vez: la AAAA solo decide cuando la A no trae direcciones, pero
    // pedirla después costaba una ida y vuelta entera en la ruta crítica.
    const [a, aaaa] = await Promise.allSettled([queryDNS(host, 'A', opts), queryDNS(host, 'AAAA', opts)]);
    if (a.status === 'rejected') return 'unknown';
    if ((a.value && a.value.Answer || []).some(r => r.type === 1)) return 'ok';
    if (a.value && a.value.Status === 3) return 'missing';
    if (aaaa.status === 'rejected') return 'unknown';
    if ((aaaa.value && aaaa.value.Answer || []).some(r => r.type === 28)) return 'ok';
    return 'missing';
}

/**
 * Política MTA-STS respetando la privacidad del auditor.
 *
 * Primero se comprueba POR DNS que `mta-sts.<dominio>` resuelva: si no, la política está
 * rota para cualquier MTA del mundo, y eso se concluye sin mandar una sola petición al
 * dominio auditado. Solo después se descarga, y únicamente si Ajustes lo permite: la
 * descarga directa deja en SUS registros la IP del auditor y el Origin de esta app, y
 * además casi siempre la bloquea CORS. Sin permiso, la política queda "no descargada"
 * (no evaluable, no penaliza).
 */
async function resolveMtaStsPolicy(domain, opts = {}) {
    const host = `mta-sts.${domain}`;
    const notFetched = (validationReason) => ({
        url: `https://${host}/.well-known/mta-sts.txt`, host, httpStatus: null, fetchOk: false, body: null,
        parsed: null, mode: null, valid: false, error: null, validationReason
    });
    if (await probeHostResolves(host, opts) === 'missing') return notFetched('host_missing');
    const s = getSettings();
    if (!s.contactAuditedHosts && !s.allowCorsProxy) return notFetched('not_fetched');
    return fetchMTASTSPolicyFile(domain, { direct: !!s.contactAuditedHosts, signal: opts.signal });
}

const MTA_STS_TXT_RE = /^v\s*=\s*STSv1(?:\s*;|$)/i;
const TLSRPT_TXT_RE = /^v\s*=\s*TLSRPTv1(?:\s*;|$)/i;

export async function getMTASTS(domain, opts = {}) {
    try {
        const data = await queryDNS(`_mta-sts.${domain}`, 'TXT', opts);
        if (!data.Answer) return null;
        const records = [];
        const matchedAnswers = [];
        for (const a of data.Answer) {
            if (a.type !== undefined && a.type !== 16) continue;
            const txt = extractTxtValue(a.data);
            if (MTA_STS_TXT_RE.test(txt)) {
                matchedAnswers.push(a);
                records.push(txt);
            }
        }
        const uniqueRecords = [...new Set(records)];
        if (!uniqueRecords.length) return null;
        const primary = uniqueRecords[0];
        const idMatch = primary.match(/id\s*=\s*([^;]+)/i);
        const ttl = _minTtl(matchedAnswers);
        const result = {
            record: primary,
            records: uniqueRecords,
            multiple: uniqueRecords.length > 1,
            id: idMatch ? idMatch[1].trim() : null,
            ...(ttl !== null ? { ttl } : {})
        };
        result.policy = await resolveMtaStsPolicy(domain, opts);
        return result;
    } catch (e) {
        _warn('Failed to get MTA-STS for %s', domain, e);
    }
    return null;
}

export async function getTLSRPT(domain, opts = {}) {
    try {
        const data = await queryDNS(`_smtp._tls.${domain}`, 'TXT', opts);
        if (!data.Answer) return null;
        const records = [];
        const matchedAnswers = [];
        for (const a of data.Answer) {
            if (a.type !== undefined && a.type !== 16) continue;
            const txt = extractTxtValue(a.data);
            if (TLSRPT_TXT_RE.test(txt)) {
                matchedAnswers.push(a);
                records.push(txt);
            }
        }
        const uniqueRecords = [...new Set(records)];
        if (!uniqueRecords.length) return null;
        const primary = uniqueRecords[0];
        const ruaMatch = primary.match(/rua\s*=\s*([^;]+)/i);
        const rua = ruaMatch ? ruaMatch[1].trim().split(',').map(s => s.trim()).filter(Boolean) : [];
        const ttl = _minTtl(matchedAnswers);
        return {
            record: primary,
            records: uniqueRecords,
            multiple: uniqueRecords.length > 1,
            rua,
            ...(ttl !== null ? { ttl } : {})
        };
    } catch (e) {
        _warn('Failed to get TLS-RPT for %s', domain, e);
    }
    return null;
}

export async function getNS(domain, opts = {}) {
    try {
        const data = await queryDNS(domain, 'NS', opts);
        if (!data.Answer) return [];
        return data.Answer
            .filter(a => a.type === 2)
            .map(a => a.data.replace(/\.$/, ''));
    } catch (e) {
        _warn('Failed to get NS for %s', domain, e);
        return [];
    }
}

export async function getSRV(domain, opts = {}) {
    const srvRecords = {};
    const checks = [
        { key: 'autodiscover', record: `_autodiscover._tcp.${domain}` },
        { key: 'imaps', record: `_imaps._tcp.${domain}` },
        { key: 'submission', record: `_submission._tcp.${domain}` }
    ];

    await Promise.all(checks.map(async check => {
        try {
            const data = await queryDNS(check.record, 'SRV', opts);
            if (data.Answer && data.Answer.length > 0) {
                srvRecords[check.key] = data.Answer
                    .filter(a => a.type === 33)
                    .map(a => {
                        const parts = a.data.split(' ');
                        return {
                            priority: parts[0],
                            weight: parts[1],
                            port: parts[2],
                            target: parts[3] ? parts[3].replace(/\.$/, '') : ''
                        };
                    });
            }
        } catch (e) {
            _warn('Failed to query SRV for %s', check.record, e);
        }
    }));

    return srvRecords;
}

// Detecta si el dominio está firmado con DNSSEC.
//   signed          : hay registros DNSKEY (type 48) publicados en el ápex
//   ad              : el resolver marcó la respuesta como Authenticated Data (validada)
//   validationKnown : el resolver valida DNSSEC, así que un AD=false SIGNIFICA algo.
//                     Google, Cloudflare y Quad9 validan; de un resolver propio no se sabe.
// DNSKEY sin AD es una zona firmada cuya cadena de confianza no valida (falta el DS en
// la zona padre, o está rota): no protege nada, y el scoring lo distingue.
export async function getDNSSEC(domain, opts = {}) {
    const validationKnown = getSettings().resolver !== 'custom';
    try {
        const data = await queryDNS(domain, 'DNSKEY', opts);
        const hasDnskey = !!(data && data.Answer && data.Answer.some(a => a.type === 48));
        const ad = !!(data && data.AD);
        return { signed: hasDnskey || ad, hasDnskey, ad, validationKnown };
    } catch (e) {
        return { signed: false, hasDnskey: false, ad: false, validationKnown, error: e.message };
    }
}

// Verifica la autorización de destinos DMARC EXTERNOS (RFC 9990 §4, antes RFC 7489 §7.1):
// si rua/ruf apunta fuera del dominio organizativo, el destino debe publicar
// `<dominio-de-la-política>._report._dmarc.<host-destino>` con un registro v=DMARC1, o
// los informes se descartan.
//   authorized: true | false | null (null = no se pudo comprobar / error de red)
//
// `policyDomain` es el dominio DONDE SE ENCONTRÓ la política (paso 3 del RFC: «prepend
// the domain name from which the policy was retrieved»). Al analizar un subdominio que
// hereda la política, ese nombre es el del dominio organizativo, no el del subdominio:
// consultar `<subdominio>._report._dmarc…` acusaba de "no autorizado" a un destino que sí
// lo estaba. `opts.orgDomain` es el dominio organizativo que ha dado el Tree Walk; sin él
// se estima con extractRootDomain.
export async function checkDMARCExternalAuth(policyDomain, uris, opts = {}) {
    if (!uris || uris.length === 0) return [];
    const analyzed = String(policyDomain).toLowerCase().replace(/\.$/, '');
    // El RFC compara DOMINIOS ORGANIZATIVOS, no cadenas exactas: comparar literales
    // acusaba de "destino externo no autorizado" a quien manda sus informes a un
    // subdominio propio (rua=…@dmarc.suempresa.com), que es la práctica habitual.
    const analyzedOrg = opts.orgDomain
        ? String(opts.orgDomain).toLowerCase().replace(/\.$/, '')
        : extractRootDomain(analyzed);
    // Primero, de forma síncrona, qué destinos hay que comprobar (sin repetir); después,
    // todos a la vez. Promise.all conserva el orden de los URIs en el resultado.
    const seen = new Set();
    const targets = [];
    for (const uri of uris) {
        const m = String(uri).match(/^\s*mailto:[^@\s]+@([^\s!,;?]+)/i);
        if (!m) continue;
        const destDomain = m[1].toLowerCase().replace(/\.$/, '');
        // Dentro del dominio organizativo ⇒ no hace falta autorización. Se compara por
        // etiquetas (sufijo) y no con la heurística de dominio raíz.
        if (isSameOrSubdomain(destDomain, analyzedOrg)) continue;
        if (!opts.orgDomain && extractRootDomain(destDomain) === analyzedOrg) continue;
        if (seen.has(destDomain)) continue;
        seen.add(destDomain);
        targets.push({ uri, destDomain });
    }
    return Promise.all(targets.map(async ({ uri, destDomain }) => {
        try {
            const data = await queryDNS(`${analyzed}._report._dmarc.${destDomain}`, 'TXT', opts);
            let authorized = false;
            let override = null;
            if (data && data.Answer) {
                for (const a of data.Answer) {
                    const txt = extractTxtValue(a.data);
                    // Paso 6: v=DMARC1 obligatorio y el primero (mismas reglas que el registro).
                    if (isDmarcRecord(txt)) {
                        authorized = true;
                        // Paso 9: el receptor puede reescribir el destino, pero solo hacia el
                        // mismo host; si no, ese rua no cuenta.
                        const rua = (parseDMARC(txt) || {}).rua;
                        if (rua) override = rua;
                        break;
                    }
                }
            }
            return { uri, destDomain, authorized, ...(override ? { override } : {}) };
        } catch {
            return { uri, destDomain, authorized: null };
        }
    }));
}

// `validated` (no enumerable, para no alterar a quien recorre los hosts) guarda si cada
// respuesta TLSA llegó validada por DNSSEC: un TLSA sin validar no lo usa ningún MTA
// (RFC 7672 §2.2).
export async function getDANE(mxHosts, opts = {}) {
    const daneRecords = {};
    const validated = {};
    Object.defineProperty(daneRecords, 'validated', { value: validated, enumerable: false });
    if (!mxHosts || mxHosts.length === 0) return daneRecords;
    const validationKnown = getSettings().resolver !== 'custom';
    await Promise.all(mxHosts.map(async mx => {
        try {
            const data = await queryDNS(`_25._tcp.${mx}`, 'TLSA', opts);
            if (data.Answer && data.Answer.length > 0) {
                daneRecords[mx] = data.Answer
                    .filter(a => a.type === 52 || a.type === 32768) // 52 is TLSA type
                    .map(a => a.data);
                if (validationKnown) validated[mx] = !!data.AD;
            }
        } catch (e) {
            _warn('Failed to query DANE for _25._tcp.%s', mx, e);
        }
    }));
    return daneRecords;
}


// ===========================================================================
// Hospedaje del correo: sondas del eje "plataforma de buzón"
//
// El MX dice quién FILTRA el correo entrante. Estas sondas responden a la otra
// pregunta, la que el MX tapa cuando hay un gateway delante: dónde VIVEN los
// buzones. Todas van por `queryDNS`, así que heredan caché, semáforo de
// concurrencia y cadena de resolvers, y no necesitan tocar la CSP.
// ===========================================================================

/**
 * Resuelve `autodiscover.<dominio>`: el endpoint de autoconfiguración de Exchange.
 * Es el mejor indicador externo de dónde están los buzones — apunta a
 * `autodiscover.outlook.com` en M365 y a infraestructura propia en on-premise.
 *
 * OJO al interpretarlo: autodiscover es un protocolo de Microsoft. Su AUSENCIA es
 * lo normal en Google Workspace y NO debe leerse como indicio de on-premise.
 *
 * `status` separa "no existe" (un dato sobre el dominio) de "no se pudo consultar" (un
 * dato sobre nosotros). La diferencia es crítica: un fallo transitorio de DNS no debe
 * leerse jamás como ausencia de autodiscover, y de ahí como indicio de servidor propio.
 *
 * @returns {Promise<{cname: string|null, ips: string[], status: 'ok'|'nxdomain'|'unavailable'}>}
 */
export async function getAutodiscover(domain, opts = {}) {
    const host = `autodiscover.${domain}`;
    let cname = null;
    const ips = [];
    // Consulta A y AAAA en paralelo para cubrir también endpoints IPv6-only.
    const [aRes, aaaaRes] = await Promise.allSettled([
        queryDNS(host, 'A', opts),
        queryDNS(host, 'AAAA', opts)
    ]);
    if (aRes.status === 'rejected' && aaaaRes.status === 'rejected') {
        _warn('Failed to resolve autodiscover for %s', domain, aRes.reason);
        return { cname: null, ips: [], status: 'unavailable' };
    }
    for (const res of [aRes, aaaaRes]) {
        if (res.status !== 'fulfilled' || !res.value || !res.value.Answer) continue;
        for (const a of res.value.Answer) {
            if (a.type === 5 && a.data && !cname) cname = String(a.data).replace(/\.$/, '').toLowerCase();
            if ((a.type === 1 || a.type === 28) && a.data) ips.push(a.data);
        }
    }
    if (!cname && !ips.length && (aRes.status === 'rejected' || aaaaRes.status === 'rejected')) {
        // Si una consulta falló y la otra vino vacía (sin NXDOMAIN confirmado), no se puede asegurar ausencia.
        const okRes = aRes.status === 'fulfilled' ? aRes.value : aaaaRes.value;
        if (!okRes || okRes.Status !== 3) {
            _warn('Incomplete autodiscover resolution for %s', domain, aRes.reason || aaaaRes.reason);
            return { cname: null, ips: [], status: 'unavailable' };
        }
    }
    const status = (cname || ips.length) ? 'ok' : 'nxdomain';
    return { cname, ips: [...new Set(ips)], status };
}

// Tenant de las cuentas PERSONALES de Microsoft (outlook.com, hotmail…). El endpoint lo
// devuelve también para dominios de consumo ajenos, como gmail.com: no es un tenant de la
// organización y se trata como "sin tenant".
const MSA_CONSUMER_TENANT = '9cd80435-793b-4f48-844b-6b3f37d1c1f3';
const ENTRA_TIMEOUT = 4000;
const GUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

/**
 * ¿Está el dominio verificado en un tenant de Microsoft Entra? Lo dice el documento de
 * descubrimiento OpenID de Microsoft, público y con CORS abierto: trae el ID del tenant
 * (en `issuer`) y su región. La consulta va a login.microsoftonline.com, nunca a un
 * servidor del dominio auditado. Se puede apagar en Ajustes.
 *
 * Lo que NO dice: dónde están los buzones. Tener tenant solo significa usar ALGÚN
 * servicio de Microsoft (google.com tiene uno), así que el clasificador de hospedaje lo
 * usa para reforzar, nunca para decidir.
 *
 * @returns {Promise<{status: 'found'|'none'|'unavailable', id?: string, region?: string|null, cloud?: string|null}>}
 */
export async function getEntraTenant(domain, opts = {}) {
    if (!isValidDomain(domain)) return { status: 'none' };
    const timeout = timeoutSignal(ENTRA_TIMEOUT, opts.signal);
    try {
        const res = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(domain)}/v2.0/.well-known/openid-configuration`, {
            signal: timeout.signal,
            credentials: 'omit',
            referrerPolicy: 'no-referrer'
        });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) {
            // AADSTS90002: "Tenant not found". Cualquier otro error no dice nada del dominio.
            const codes = Array.isArray(json.error_codes) ? json.error_codes : [];
            return { status: codes.includes(90002) ? 'none' : 'unavailable' };
        }
        const m = String(json.issuer || '').match(GUID_RE);
        if (!m) return { status: 'unavailable' };
        const id = m[0].toLowerCase();
        if (id === MSA_CONSUMER_TENANT) return { status: 'none' };
        return { status: 'found', id, region: json.tenant_region_scope || null, cloud: json.cloud_instance_name || null };
    } catch {
        if (opts.signal && opts.signal.aborted) throw abortError();
        return { status: 'unavailable' };
    } finally {
        timeout.done();
    }
}

// Puente propio (Cloudflare Worker, worker/realm.js) hacia el servicio de Microsoft que
// dice cómo inicia sesión un dominio. Microsoft no envía CORS en ese servicio, así que el
// navegador no puede leerlo directamente.
const IDENTITY_TIMEOUT = 5000;

/**
 * ¿Cómo inicia sesión en Microsoft 365 el dominio: lo gestiona Entra ID ("Managed") o se
 * delega en otro proveedor de identidad ("Federated", con su URL)? La consulta va al
 * Worker de la app, que pregunta a login.microsoftonline.com: nunca a un servidor del
 * dominio auditado. Se puede apagar en Ajustes.
 *
 * @returns {Promise<{status: 'ok', namespaceType: 'Managed'|'Federated'|'Unknown', consumer: boolean, authUrl: string|null, protocol: string|null, brand: string|null, seamlessSso: boolean} | {status: 'unavailable'}>}
 */
export async function getIdentityRealm(domain, opts = {}) {
    if (!isValidDomain(domain)) return { status: 'unavailable' };
    const timeout = timeoutSignal(IDENTITY_TIMEOUT, opts.signal);
    try {
        const res = await fetch(`${APP_SERVICE_URL}/realm?domain=${encodeURIComponent(domain)}`, {
            signal: timeout.signal,
            credentials: 'omit',
            referrerPolicy: 'no-referrer'
        });
        if (!res.ok) return { status: 'unavailable' };
        const json = await res.json().catch(() => null);
        if (!json || !['Managed', 'Federated', 'Unknown'].includes(json.namespaceType)) return { status: 'unavailable' };
        return {
            status: 'ok',
            namespaceType: json.namespaceType,
            consumer: json.consumer === true,
            authUrl: typeof json.authUrl === 'string' ? json.authUrl : null,
            protocol: typeof json.protocol === 'string' ? json.protocol : null,
            brand: typeof json.brand === 'string' ? json.brand : null,
            seamlessSso: json.seamlessSso === true
        };
    } catch {
        if (opts.signal && opts.signal.aborted) throw abortError();
        return { status: 'unavailable' };
    } finally {
        timeout.done();
    }
}

// El nombre de un ASN no cambia entre consultas y muchas IPs comparten ASN: sin
// memoizar, un análisis repetiría la misma consulta una vez por IP.
const _asNameCache = new Map();

/**
 * Nombre de la organización dueña de un ASN, vía Team Cymru sobre DNS.
 * `AS8075.asn.cymru.com` TXT → "8075 | US | arin | … | MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US"
 */
async function getASName(asn, opts = {}) {
    if (!asn) return null;
    if (_asNameCache.has(asn)) return _asNameCache.get(asn);
    let name = null;
    try {
        const data = await queryDNS(`AS${asn}.asn.cymru.com`, 'TXT', opts);
        const txt = extractTxtValue(((data && data.Answer) || []).map(a => a.data).find(Boolean) || '');
        // El último campo del TXT es la descripción de la organización.
        const parts = txt.split('|').map(s => s.trim());
        if (parts.length >= 5 && parts[4]) name = parts[4];
    } catch (e) {
        // Una cancelación no dice nada del ASN: memorizar su null lo dejaría sin nombre
        // para el resto de la sesión.
        if (isAbortError(e)) return null;
        _warn('Failed to resolve AS name for AS%s', asn, e);
    }
    _asNameCache.set(asn, name);
    return name;
}

/**
 * Perfila una IP: a qué ASN pertenece, de quién es ese ASN y qué PTR tiene.
 *
 * El ASN es la señal más fuerte de infraestructura propia: cuando una empresa
 * anuncia sus propios rangos, el ASN lleva literalmente su nombre (AS_GRUPOMODA,
 * ASTIENDAS). Se usa el mapeo IP→ASN de Team Cymru, que se sirve por DNS y por
 * tanto funciona igual que cualquier otra consulta de la herramienta.
 *
 * Degrada con elegancia: si Cymru no responde (algunos resolvers corporativos lo
 * filtran), se devuelven los campos a null y la clasificación simplemente pierde
 * esa señal en vez de fallar.
 *
 * @returns {Promise<{ip: string, asn: string|null, asName: string|null, prefix: string|null, cc: string|null, ptr: string|null}>}
 */
export async function getIpIntel(ip, opts = {}) {
    const out = { ip, asn: null, asName: null, prefix: null, cc: null, ptr: null };
    const reversed = reverseIpForDns(ip);
    if (!reversed) return out;
    const zone = ip.includes(':') ? 'origin6.asn.cymru.com' : 'origin.asn.cymru.com';
    const arpa = ip.includes(':') ? 'ip6.arpa' : 'in-addr.arpa';

    const [cymru, ptr] = await Promise.all([
        queryDNS(`${reversed}.${zone}`, 'TXT', opts).catch(() => null),
        queryDNS(`${reversed}.${arpa}`, 'PTR', opts).catch(() => null)
    ]);

    if (cymru && cymru.Answer) {
        // "204748 | 195.77.160.0/23 | ES | ripencc | 1996-12-02"
        const txt = extractTxtValue(cymru.Answer.map(a => a.data).find(Boolean) || '');
        const parts = txt.split('|').map(s => s.trim());
        if (parts[0]) out.asn = parts[0].split(/\s+/)[0]; // el campo puede traer varios ASN
        if (parts[1]) out.prefix = parts[1];
        if (parts[2]) out.cc = parts[2];
    }
    if (ptr && ptr.Answer) {
        const rec = ptr.Answer.find(a => a.type === 12 && a.data);
        if (rec) out.ptr = String(rec.data).replace(/\.$/, '').toLowerCase();
    }
    if (out.asn) out.asName = await getASName(out.asn, opts);
    return out;
}

/**
 * Consulta selectores DKIM CONSERVANDO el destino del CNAME.
 *
 * `getDKIM` se queda solo con el TXT `v=DKIM1` y descarta la cadena, pero en M365
 * el CNAME es justo lo interesante: `selector1._domainkey.<dominio>` →
 * `selector1-<dominio>._domainkey.<TENANT>.onmicrosoft.com`. Ese destino demuestra
 * que existe un tenant de Microsoft 365 y hasta revela su nombre.
 *
 * Lo que NO demuestra: dónde están los buzones. Un tenant puede coexistir con un
 * Exchange local — que es precisamente el caso híbrido que interesa detectar.
 *
 * @returns {Promise<Array<{selector: string, cname: string|null, hasKey: boolean}>>}
 */
export async function getDkimSelectorChain(domain, selectors = ['selector1', 'selector2'], opts = {}) {
    const results = await Promise.all(selectors.map(async (selector) => {
        const out = { selector, cname: null, hasKey: false };
        try {
            // Misma consulta (nombre, tipo) que hace getDKIM para selector1: la caché
            // de queryDNS la sirve sin tráfico adicional.
            const data = await queryDNS(`${selector}._domainkey.${domain}`, 'TXT', opts);
            for (const a of (data && data.Answer) || []) {
                if (a.type === 5 && a.data && !out.cname) {
                    out.cname = String(a.data).replace(/\.$/, '').toLowerCase();
                }
                if (a.type === 16 && isDkimKeyRecord(extractTxtValue(a.data))) out.hasKey = true;
            }
        } catch (e) {
            _warn('Failed to resolve DKIM chain %s._domainkey.%s', selector, domain, e);
        }
        return out;
    }));
    return results;
}

/**
 * Resuelve los dominios parecidos generados por lookalike.js: cuáles están registrados,
 * cuáles pueden recibir correo (MX) y cuáles son, probablemente, del propio dominio.
 *
 * Usa queryDNS, así que respeta la piscina de consultas y la caché, y lo que se envía al
 * resolver es lo mismo que en el resto del análisis: nombres de dominio. NXDOMAIN es
 * "libre"; un SERVFAIL o un fallo de red no se da por registrado, se cuenta aparte.
 *
 * @param {Array<{domain, technique}>} candidates
 * @param {{ domain: string, mx: string[], ns: string[] }} baseline el dominio auditado
 * @returns {Promise<{ checked: number, found: Array, unresolved: number }>}
 */
export async function checkLookalikes(candidates, baseline, opts = {}) {
    let unresolved = 0;
    const found = [];
    await Promise.all(candidates.map(async (candidate, index) => {
        let data;
        try {
            data = await queryDNS(candidate.domain, 'MX', opts);
        } catch {
            unresolved++;
            return;
        }
        if (data && data.Status === 3) return; // NXDOMAIN: libre
        const mx = _parseMxAnswer(data).map(r => r.host).filter(isDeliverableMx);
        // Sin MX que entregue no puede recibir correo: basta con saber que está registrada,
        // y no se gastan tres consultas más (con marcas muy imitadas son decenas).
        if (!mx.length) {
            found.push({ ...candidate, index, mx, ns: [], kind: 'registered' });
            return;
        }
        // Para reconocer los registros defensivos: sus NS, y adónde apuntan su SPF y su
        // DMARC. Un fallo en cualquiera de las tres solo deja la heurística con menos datos.
        const txtOf = (name) => queryDNS(name, 'TXT', opts)
            .then(d => (d.Answer || []).filter(a => a.type === 16).map(a => extractTxtValue(a.data)))
            .catch(() => null);
        const [ns, txt, dmarc] = await Promise.all([getNS(candidate.domain, opts), txtOf(candidate.domain), txtOf(`_dmarc.${candidate.domain}`)]);
        const links = ownershipLinks(txt || [], dmarc || []);
        const dmarcAddrs = extractDmarcReportAddrs(dmarc || []);
        const txtTokens = extractVerificationTokens(txt || []);
        // El SPF dice si puede enviar correo en su nombre (lo usa assessLookalikeRisk): null
        // si no publica, undefined si no se pudo consultar.
        const spf = txt ? (txt.find(isSpfRecord) || null) : undefined;
        const dmarcRec = dmarc ? (dmarc.find(isDmarcRecord) || null) : undefined;
        const ownReason = lookalikeOwnershipReason({ mx, ns, links, dmarcAddrs, txtTokens }, baseline);
        const kind = ownReason ? 'own' : 'mx';
        found.push({
            ...candidate,
            index,
            mx,
            ns,
            spf,
            ...(dmarcRec !== undefined ? { dmarc: dmarcRec } : {}),
            kind,
            ...(ownReason ? { ownReason } : {})
        });
    }));
    // Primero lo que puede recibir correo y no es del auditado; dentro de cada grupo, el
    // orden de prioridad del generador.
    const RANK = { mx: 0, registered: 1, own: 2 };
    found.sort((a, b) => (RANK[a.kind] - RANK[b.kind]) || (a.index - b.index));
    return { checked: candidates.length, found: found.map(({ index: _i, ...rest }) => rest), unresolved };
}

/**
 * Consulta los subdominios elegidos por selectMailSubdomains (vistos en Certificate
 * Transparency): su SPF, sus MX y la política DMARC que les aplica (la suya o la heredada
 * con `sp`). Devuelve solo los que envían o reciben correo, primero los suplantables.
 *
 * Son nombres de la zona auditada: quien llama lo lanza cuando el análisis principal ya ha
 * terminado y con prioridad baja, para no quitarle huecos.
 *
 * @param {string[]} names
 * @returns {Promise<{ checked: number, found: Array, unresolved: number }>}
 */
export async function checkMailSubdomains(names, opts = {}) {
    let unresolved = 0;
    const rows = await Promise.all((names || []).map(async (name) => {
        const [spf, mx, dmarc, cnameRes] = await Promise.allSettled([
            getSPF(name, opts),
            getMX(name, opts),
            discoverDmarcPolicy(name, opts),
            queryDNS(name, 'CNAME', opts)
        ]);
        const cnameAnswer = cnameRes.status === 'fulfilled' && cnameRes.value && cnameRes.value.Answer
            ? cnameRes.value.Answer.find(a => a.type === 5 && a.data)
            : null;
        const cname = cnameAnswer ? String(cnameAnswer.data).replace(/\.$/, '').toLowerCase() : null;
        if (!cname && spf.status === 'rejected' && mx.status === 'rejected') {
            unresolved++;
            return null;
        }
        let cnameNxdomain = false;
        if (cname) {
            const targetRes = await queryDNS(cname, 'A', opts).catch(() => null);
            cnameNxdomain = Boolean(targetRes && targetRes.Status === 3);
        }
        // Un nodo con CNAME no puede tener TXT ni MX propios (RFC 1034 §3.6.2 / RFC 2181 §10.1):
        // los que devuelve el resolver recursivo pertenecen al destino del alias (p. ej. el SPF
        // o MX corporativo de Shopify, Vercel o SendGrid), no al subdominio auditado.
        const row = classifyMailSubdomain(name, {
            spf: !cname && spf.status === 'fulfilled' ? spf.value.record : null,
            mx: !cname && mx.status === 'fulfilled' ? mx.value.map(r => r.host) : [],
            dmarc: dmarc.status === 'fulfilled' ? dmarc.value : null,
            dmarcUnavailable: dmarc.status === 'rejected',
            cname,
            cnameNxdomain
        });
        return row.sends || row.receives || row.danglingCname || row.takeoverState === 'wildcard_saas' ? row : null;
    }));
    if (opts.signal && opts.signal.aborted) throw abortError();
    const found = rows.filter(Boolean)
        .sort((a, b) => (Number(b.danglingCname === true) - Number(a.danglingCname === true))
            || (Number(b.spoofable === true && (b.sends || b.receives)) - Number(a.spoofable === true && (a.sends || a.receives)))
            || (Number(b.takeoverState === 'wildcard_saas') - Number(a.takeoverState === 'wildcard_saas'))
            || a.name.localeCompare(b.name));
    return { checked: (names || []).length, found, unresolved };
}
