// worker/realm.js — Cloudflare Worker: "¿cómo inicia sesión en Microsoft 365 este dominio?"
//
// Microsoft publica, sin autenticación, cómo se resuelve el inicio de sesión de cualquier
// dirección: si lo gestiona el propio Microsoft Entra ID ("Managed") o si lo delega en otro
// proveedor de identidad ("Federated": Okta, AD FS, Duo, Ping…), cuya URL incluye. Ese
// servicio no envía cabeceras CORS, así que una página estática no puede leerlo: este Worker
// hace de puente y NADA más.
//
//   · Solo consulta login.microsoftonline.com, y solo para un nombre de dominio válido.
//     No es un proxy genérico: no acepta URLs.
//   · Nunca contacta con el dominio auditado.
//   · Devuelve únicamente los campos que usa la app, y la URL del proveedor SIN su query
//     (lleva el nombre de usuario de la consulta).
//   · No guarda ni registra nada. La respuesta se cachea unas horas en el borde para no
//     repetir la misma consulta a Microsoft.
//
// Uso: GET /realm?domain=example.com

const REALM_URL = (domain) =>
    `https://login.microsoftonline.com/common/userrealm/?user=${encodeURIComponent(`nobody@${domain}`)}&api-version=2.1&checkForMicrosoftAccount=false`;

// Orígenes que pueden leer la respuesta desde el navegador: la app publicada y el
// servidor local de desarrollo.
const ALLOWED_ORIGINS = [/^https:\/\/danielsanmartin-lang\.github\.io$/, /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/];

const UPSTREAM_TIMEOUT = 5000;
const CACHE_SECONDS = 6 * 3600;
// Etiquetas DNS (LDH), al menos dos, TLD alfabético o IDN en punycode. 253 caracteres máx.
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

export function normalizeDomain(raw) {
    const d = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
    return DOMAIN_RE.test(d) ? d : null;
}

function corsHeaders(origin) {
    const h = { Vary: 'Origin' };
    if (origin && ALLOWED_ORIGINS.some((re) => re.test(origin))) {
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

export async function handleRequest(request, { fetchImpl = fetch, cache = null } = {}) {
    const origin = request.headers.get('Origin');
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
    if (request.method !== 'GET') return json({ error: 'method_not_allowed' }, 405, origin);

    const url = new URL(request.url);
    if (url.pathname !== '/realm') return json({ error: 'not_found' }, 404, origin);
    const domain = normalizeDomain(url.searchParams.get('domain'));
    if (!domain) return json({ error: 'invalid_domain' }, 400, origin);

    // La caché va por dominio, sin Origin: la respuesta es la misma para todos.
    const cacheKey = new Request(`https://realm.cache/${domain}`);
    if (cache) {
        const hit = await cache.match(cacheKey);
        if (hit) return json(await hit.json(), 200, origin, CACHE_SECONDS);
    }

    let upstream;
    try {
        upstream = await fetchImpl(REALM_URL(domain), {
            headers: { Accept: 'application/json' },
            signal: AbortSignal.timeout(UPSTREAM_TIMEOUT)
        });
    } catch {
        return json({ error: 'upstream_unavailable' }, 502, origin);
    }
    if (!upstream.ok) return json({ error: 'upstream_error', status: upstream.status }, 502, origin);
    const raw = await upstream.json().catch(() => null);
    if (!raw) return json({ error: 'upstream_error' }, 502, origin);

    const body = trimRealm(raw, domain);
    if (cache) {
        await cache.put(cacheKey, new Response(JSON.stringify(body), {
            headers: { 'Content-Type': 'application/json', 'Cache-Control': `public, max-age=${CACHE_SECONDS}` }
        }));
    }
    return json(body, 200, origin, CACHE_SECONDS);
}

export default {
    async fetch(request) {
        const cache = typeof caches !== 'undefined' ? caches.default : null;
        return handleRequest(request, { cache });
    }
};
