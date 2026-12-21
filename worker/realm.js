// worker/realm.js — Cloudflare Worker de la app. Dos consultas que una página estática no
// puede hacer bien por sí sola, y NADA más:
//
//   GET /realm?domain=example.com
//     ¿Cómo inicia sesión en Microsoft 365 este dominio? Microsoft publica, sin
//     autenticación, si lo gestiona Microsoft Entra ID ("Managed") o si lo delega en otro
//     proveedor de identidad ("Federated": Okta, AD FS, Duo, Ping…), cuya URL incluye. Ese
//     servicio no envía cabeceras CORS y el navegador no puede leerlo.
//
//   GET /ct?domain=example.com[&exact=1]
//     Certificados públicos (Certificate Transparency) de un dominio y sus subdominios o,
//     con `exact`, solo del nombre exacto. crt.sh tarda y se cae a menudo: aquí se puede
//     esperar más, usar una clave de Certspotter y compartir la respuesta entre visitantes.
//
// Reglas:
//   · Solo acepta un nombre de dominio válido, nunca una URL: no es un proxy genérico.
//   · Solo responde a la app (cabecera Origin) y con un tope de peticiones por IP. Origin
//     se puede falsificar fuera de un navegador; lo que frena el abuso es el tope.
//   · Nunca contacta con el dominio auditado.
//   · Devuelve únicamente los campos que usa la app, y la URL del proveedor SIN su query
//     (lleva el nombre de usuario de la consulta).
//   · No registra nada. La respuesta de cada dominio se cachea unas horas en el borde de
//     Cloudflare para no repetir la misma consulta; no se asocia a quien la pidió.

const REALM_URL = (domain) =>
    `https://login.microsoftonline.com/common/userrealm/?user=${encodeURIComponent(`nobody@${domain}`)}&api-version=2.1&checkForMicrosoftAccount=false`;

// Orígenes a los que se responde: la app publicada y el
// servidor local de desarrollo.
const ALLOWED_ORIGINS = [/^https:\/\/danielsanmartin-lang\.github\.io$/, /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/];

const UPSTREAM_TIMEOUT = 5000;
const CACHE_SECONDS = 6 * 3600;

// crt.sh tarda varios segundos con dominios grandes, y a veces responde megas.
const CRTSH_TIMEOUT = 20000;
const CERTSPOTTER_TIMEOUT = 6000;
const CT_CACHE_SECONDS = 24 * 3600;
// Para "no hay certificados" (crt.sh a veces contesta vacío cuando va mal) y para lo que ya
// salía de la caché, que no se sabe cuánto lleva en ella.
const SHORT_CACHE_SECONDS = 3600;
const CT_MAX_CHARS = 4_000_000;
const CT_MAX_NAMES = 3000;
const CT_MAX_CERTS = 200;
// Etiquetas DNS (LDH), al menos dos, TLD alfabético o IDN en punycode. 253 caracteres máx.
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

export function normalizeDomain(raw) {
    const d = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
    return DOMAIN_RE.test(d) ? d : null;
}

const isAllowedOrigin = (origin) => !!origin && ALLOWED_ORIGINS.some((re) => re.test(origin));

function corsHeaders(origin) {
    const h = { Vary: 'Origin' };
    if (isAllowedOrigin(origin)) {
        h['Access-Control-Allow-Origin'] = origin;
        h['Access-Control-Allow-Methods'] = 'GET, OPTIONS';
        h['Access-Control-Max-Age'] = '86400';
    }
    return h;
}

function json(body, status, origin, cacheSeconds = 0) {
    return new Response(JSON.stringify(body), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': cacheSeconds ? `public, max-age=${cacheSeconds}` : 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            ...corsHeaders(origin)
        }
    });
}

/** Deja solo lo que la app necesita. La URL del proveedor pierde la query (lleva el usuario). */
export function trimRealm(raw, domain) {
    const r = raw && typeof raw === 'object' ? raw : {};
    let authUrl = null;
    if (typeof r.AuthURL === 'string') {
        try {
            const u = new URL(r.AuthURL);
            if (u.protocol === 'https:' || u.protocol === 'http:') authUrl = `${u.protocol}//${u.host}${u.pathname}`;
        } catch { /* URL rota: se ignora */ }
    }
    const ns = ['Managed', 'Federated', 'Unknown'].includes(r.NameSpaceType) ? r.NameSpaceType : 'Unknown';
    return {
        domain,
        namespaceType: ns,
        // Dominio de consumo (gmail.com, outlook.com…): Microsoft lo "federa" con las
        // cuentas personales; no dice nada de una organización.
        consumer: r.ConsumerDomain === true || String(r.DomainName || '').toLowerCase() === 'live.com',
        authUrl,
        protocol: typeof r.federation_protocol === 'string' ? r.federation_protocol : null,
        brand: typeof r.FederationBrandName === 'string' ? r.FederationBrandName.slice(0, 120) : null,
        seamlessSso: r.is_dsso_enabled === true,
        cloud: typeof r.cloud_instance_name === 'string' ? r.cloud_instance_name : null
    };
}

// ===== Certificate Transparency =====

async function fetchCt(fetchImpl, url, timeout, headers = {}) {
    const res = await fetchImpl(url, { headers: { Accept: 'application/json', ...headers }, signal: AbortSignal.timeout(timeout) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > CT_MAX_CHARS) throw new Error('too_large');
    const list = JSON.parse(text);
    if (!Array.isArray(list)) throw new Error('unexpected_body');
    return list;
}

// "C=US, O=Let's Encrypt, CN=R11" → "Let's Encrypt". El valor va entre comillas si lleva comas.
function issuerOrg(name) {
    const m = String(name || '').match(/(?:^|,\s*)O=(?:"([^"]+)"|([^,]+))/) || String(name || '').match(/(?:^|,\s*)CN=()?([^,]+)/);
    return m ? (m[1] || m[2]).trim() : null;
}

async function fromCrtSh(domain, exact, fetchImpl) {
    // Con `exact` se piden también los caducados: dicen desde cuándo tiene certificados.
    const q = exact ? encodeURIComponent(domain) : `%25.${encodeURIComponent(domain)}`;
    const list = await fetchCt(fetchImpl, `https://crt.sh/?q=${q}&output=json&deduplicate=Y${exact ? '' : '&exclude=expired'}`, CRTSH_TIMEOUT);
    return list.map((e) => ({
        names: [...String(e.name_value || '').split('\n'), e.common_name],
        notBefore: e.not_before,
        notAfter: e.not_after,
        issuer: issuerOrg(e.issuer_name)
    }));
}

async function fromCertspotter(domain, exact, fetchImpl, key) {
    const list = await fetchCt(fetchImpl,
        `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}${exact ? '&expand=issuer' : '&include_subdomains=true&expand=dns_names'}`,
        CERTSPOTTER_TIMEOUT, { Authorization: `Bearer ${key}` });
    return list.map((e) => ({
        names: e.dns_names || [],
        notBefore: e.not_before,
        notAfter: e.not_after,
        issuer: (e.issuer && (e.issuer.friendly_name || issuerOrg(e.issuer.name))) || null
    }));
}

/**
 * Las dos fuentes, en el orden que conviene a cada pregunta. Para los nombres, primero
 * Certspotter si hay clave (responde en menos de un segundo). Para un nombre exacto,
 * primero crt.sh, el único que guarda el historial (`history`).
 * Un certificado siempre tiene nombres: una lista vacía de la primera se contrasta.
 * @returns {Promise<object|null>} null si no contestó ninguna
 */
export async function lookupCt(domain, exact, { fetchImpl = fetch, certspotterKey = null } = {}) {
    const crtsh = { history: true, run: () => fromCrtSh(domain, exact, fetchImpl) };
    const spotter = certspotterKey ? { history: false, run: () => fromCertspotter(domain, exact, fetchImpl, certspotterKey) } : null;
    const sources = (exact ? [crtsh, spotter] : [spotter, crtsh]).filter(Boolean);
    let best = null;
    for (const source of sources) {
        const list = await source.run().catch(() => null);
        if (!list) continue;
        if (!best || list.length) best = { list, history: source.history };
        if (list.length) break;
    }
    if (!best) return null;
    if (!exact) {
        const names = new Set(best.list.flatMap((c) => c.names).filter((n) => typeof n === 'string').map((n) => n.trim().toLowerCase()).filter(Boolean));
        return { domain, names: [...names].slice(0, CT_MAX_NAMES) };
    }
    const dated = best.list
        .filter((c) => !Number.isNaN(Date.parse(c.notBefore)))
        .sort((a, b) => Date.parse(b.notBefore) - Date.parse(a.notBefore));
    // Los más recientes y, si hay historial, la fecha del más antiguo aunque no quepa.
    return {
        domain,
        certs: dated.slice(0, CT_MAX_CERTS).map(({ notBefore, notAfter, issuer }) => ({ notBefore, notAfter: notAfter || null, issuer })),
        firstSeen: best.history && dated.length ? dated[dated.length - 1].notBefore : null
    };
}

// ===== Peticiones =====

async function lookupRealm(domain, { fetchImpl = fetch } = {}) {
    const upstream = await fetchImpl(REALM_URL(domain), {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT)
    }).catch(() => null);
    const raw = upstream && upstream.ok ? await upstream.json().catch(() => null) : null;
    return raw ? trimRealm(raw, domain) : null;
}

/**
 * @param {Request} request
 * @param {{ fetchImpl?: typeof fetch, cache?: Cache|null, limiter?: { limit(o: { key: string }): Promise<{ success: boolean }> }|null, certspotterKey?: string|null }} deps
 */
export async function handleRequest(request, { fetchImpl = fetch, cache = null, limiter = null, certspotterKey = null } = {}) {
    const origin = request.headers.get('Origin');
    if (!isAllowedOrigin(origin)) return json({ error: 'forbidden_origin' }, 403, origin);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405, origin);

    const url = new URL(request.url);
    if (url.pathname !== '/realm' && url.pathname !== '/ct') return json({ error: 'not_found' }, 404, origin);
    const domain = normalizeDomain(url.searchParams.get('domain'));
    if (!domain) return json({ error: 'invalid_domain' }, 400, origin);

    if (limiter) {
        const { success } = await limiter.limit({ key: request.headers.get('CF-Connecting-IP') || 'unknown' });
        if (!success) return json({ error: 'rate_limited' }, 429, origin);
    }

    const exact = url.searchParams.get('exact') === '1';
    const query = url.pathname === '/realm'
        ? { key: `realm/${domain}`, seconds: CACHE_SECONDS, run: () => lookupRealm(domain, { fetchImpl }) }
        : { key: `ct/${exact ? 'exact' : 'names'}/${domain}`, seconds: CT_CACHE_SECONDS, run: () => lookupCt(domain, exact, { fetchImpl, certspotterKey }) };

    // La caché va por consulta, sin Origin: la respuesta es la misma para todos.
    const cacheKey = new Request(`https://cache.esc-realm/${query.key}`);
    if (cache) {
        const hit = await cache.match(cacheKey);
        if (hit) return json(await hit.json(), 200, origin, SHORT_CACHE_SECONDS);
    }

    const body = await query.run();
    // Un fallo de la fuente nunca se convierte en un veredicto, ni se cachea.
    if (!body) return json({ error: 'upstream_error' }, 502, origin);
    const list = body.names || body.certs;
    const seconds = list && !list.length ? SHORT_CACHE_SECONDS : query.seconds;
    if (cache) {
        await cache.put(cacheKey, new Response(JSON.stringify(body), {
            headers: { 'Content-Type': 'application/json', 'Cache-Control': `public, max-age=${seconds}` }
        }));
    }
    return json(body, 200, origin, seconds);
}

export default {
    async fetch(request, env = {}) {
        const cache = typeof caches !== 'undefined' ? caches.default : null;
        return handleRequest(request, { cache, limiter: env.LIMITER || null, certspotterKey: env.CERTSPOTTER_KEY || null });
    }
};
