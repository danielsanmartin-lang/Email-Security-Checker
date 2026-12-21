import { describe, it, expect, vi } from 'vitest';
import worker, { handleRequest, lookupCt, normalizeDomain, trimRealm } from './realm.js';

const APP = 'https://danielsanmartin-lang.github.io';
const req = (path, { method = 'GET', origin = APP } = {}) =>
    new Request(`https://esc-realm.example.workers.dev${path}`, { method, headers: origin ? { Origin: origin } : {} });
const upstream = (body, status = 200) => vi.fn(async () => new Response(JSON.stringify(body), { status }));

const FEDERATED = {
    NameSpaceType: 'Federated',
    federation_protocol: 'WSTrust',
    Login: 'nobody@adobe.com',
    AuthURL: 'https://adobe.okta.com/app/office365/kxg149x5TOLQDOUEMHSP/sso/wsfed/passive?username=nobody%40adobe.com&wa=wsignin1.0',
    DomainName: 'adobe.com',
    FederationBrandName: 'Adobe',
    cloud_instance_name: 'microsoftonline.com'
};

describe('normalizeDomain', () => {
    it('acepta dominios válidos y los normaliza', () => {
        expect(normalizeDomain(' Example.COM. ')).toBe('example.com');
        expect(normalizeDomain('sub.example.co.uk')).toBe('sub.example.co.uk');
        expect(normalizeDomain('xn--bcher-kva.example')).toBe('xn--bcher-kva.example');
    });
    it('rechaza URLs, direcciones y basura', () => {
        for (const bad of ['', null, 'localhost', 'https://example.com', 'a@b.com', 'example.com/x', '-a.com', 'a..com', 'example.c0m', '1.2.3.4']) {
            expect(normalizeDomain(bad)).toBeNull();
        }
    });
});

describe('trimRealm', () => {
    it('quita la query de la URL del proveedor (lleva el usuario consultado)', () => {
        const r = trimRealm(FEDERATED, 'adobe.com');
        expect(r).toEqual({
            domain: 'adobe.com',
            namespaceType: 'Federated',
            consumer: false,
            authUrl: 'https://adobe.okta.com/app/office365/kxg149x5TOLQDOUEMHSP/sso/wsfed/passive',
            protocol: 'WSTrust',
            brand: 'Adobe',
            seamlessSso: false,
            cloud: 'microsoftonline.com'
        });
        expect(JSON.stringify(r)).not.toContain('nobody');
    });
    it('marca los dominios de consumo y normaliza valores raros', () => {
        expect(trimRealm({ NameSpaceType: 'Federated', DomainName: 'live.com', AuthURL: 'https://login.live.com/login.srf?x=1' }, 'gmail.com').consumer).toBe(true);
        expect(trimRealm({ NameSpaceType: 'Federated', ConsumerDomain: true }, 'gmail.com').consumer).toBe(true);
        const odd = trimRealm({ NameSpaceType: 'Raro', AuthURL: 'javascript:alert(1)', is_dsso_enabled: true }, 'x.com');
        expect(odd.namespaceType).toBe('Unknown');
        expect(odd.authUrl).toBeNull();
        expect(odd.seamlessSso).toBe(true);
        expect(trimRealm({ AuthURL: 'no es una url' }, 'x.com').authUrl).toBeNull();
        expect(trimRealm(null, 'x.com').namespaceType).toBe('Unknown');
    });
});

describe('handleRequest', () => {
    it('consulta a Microsoft con el dominio y devuelve el resultado recortado con CORS para la app', async () => {
        const fetchImpl = upstream(FEDERATED);
        const res = await handleRequest(req('/realm?domain=Adobe.com'), { fetchImpl });
        expect(res.status).toBe(200);
        expect(res.headers.get('Access-Control-Allow-Origin')).toBe(APP);
        expect(res.headers.get('Cache-Control')).toMatch(/max-age=\d+/);
        const body = await res.json();
        expect(body.namespaceType).toBe('Federated');
        const called = fetchImpl.mock.calls[0][0];
        expect(called).toMatch(/^https:\/\/login\.microsoftonline\.com\/common\/userrealm\//);
        expect(called).toContain('nobody%40adobe.com');
    });

    it('solo responde a la app publicada y al servidor local de desarrollo', async () => {
        const fetchImpl = upstream(FEDERATED);
        for (const origin of ['https://evil.example', 'https://danielsanmartin-lang.github.io.evil.example', null]) {
            for (const path of ['/realm?domain=a.com', '/ct?domain=a.com']) {
                const res = await handleRequest(req(path, { origin }), { fetchImpl });
                expect(res.status).toBe(403);
                expect(res.headers.get('Access-Control-Allow-Origin')).toBeNull();
            }
        }
        expect(fetchImpl).not.toHaveBeenCalled();
        const local = await handleRequest(req('/realm?domain=a.com', { origin: 'http://localhost:8080' }), { fetchImpl });
        expect(local.status).toBe(200);
        expect(local.headers.get('Access-Control-Allow-Origin')).toBe('http://localhost:8080');
    });

    it('con el tope por IP agotado responde 429 sin consultar a nadie', async () => {
        const fetchImpl = upstream(FEDERATED);
        const limiter = { limit: vi.fn(async () => ({ success: false })) };
        const request = req('/realm?domain=a.com');
        request.headers.set('CF-Connecting-IP', '192.0.2.7');
        const res = await handleRequest(request, { fetchImpl, limiter });
        expect(res.status).toBe(429);
        expect(res.headers.get('Access-Control-Allow-Origin')).toBe(APP);
        expect(limiter.limit).toHaveBeenCalledWith({ key: '192.0.2.7' });
        expect(fetchImpl).not.toHaveBeenCalled();
    });

    it('responde al preflight y rechaza otros métodos, rutas y dominios', async () => {
        const fetchImpl = upstream(FEDERATED);
        expect((await handleRequest(req('/realm', { method: 'OPTIONS' }), { fetchImpl })).status).toBe(204);
        expect((await handleRequest(req('/realm?domain=a.com', { method: 'POST' }), { fetchImpl })).status).toBe(405);
        expect((await handleRequest(req('/otra?domain=a.com'), { fetchImpl })).status).toBe(404);
        expect((await handleRequest(req('/realm?domain=https://a.com/x'), { fetchImpl })).status).toBe(400);
        expect((await handleRequest(req('/realm'), { fetchImpl })).status).toBe(400);
        expect(fetchImpl).not.toHaveBeenCalled();
    });

    it('un fallo de Microsoft es 502, nunca un veredicto', async () => {
        const down = vi.fn(async () => { throw new Error('net'); });
        expect((await handleRequest(req('/realm?domain=a.com'), { fetchImpl: down })).status).toBe(502);
        expect((await handleRequest(req('/realm?domain=a.com'), { fetchImpl: upstream({}, 500) })).status).toBe(502);
        const notJson = vi.fn(async () => new Response('<html>', { status: 200 }));
        expect((await handleRequest(req('/realm?domain=a.com'), { fetchImpl: notJson })).status).toBe(502);
    });

    it('cachea por dominio y no repite la consulta', async () => {
        const store = new Map();
        const cache = {
            match: vi.fn(async (k) => (store.has(k.url) ? new Response(store.get(k.url)) : undefined)),
            put: vi.fn(async (k, r) => { store.set(k.url, await r.text()); })
        };
        const fetchImpl = upstream(FEDERATED);
        await handleRequest(req('/realm?domain=adobe.com'), { fetchImpl, cache });
        const second = await handleRequest(req('/realm?domain=ADOBE.com'), { fetchImpl, cache });
        expect(fetchImpl).toHaveBeenCalledTimes(1);
        expect((await second.json()).authUrl).toContain('adobe.okta.com');
    });

    it('el export por defecto funciona sin caché del borde', async () => {
        const original = globalThis.fetch;
        globalThis.fetch = upstream(FEDERATED);
        try {
            const res = await worker.fetch(req('/realm?domain=adobe.com'));
            expect(res.status).toBe(200);
        } finally {
            globalThis.fetch = original;
        }
    });
});

describe('/ct (Certificate Transparency)', () => {
    const CRT = [
        { name_value: 'WWW.a.com\nmail.a.com', common_name: 'a.com', not_before: '2026-10-01T00:00:00', not_after: '2026-12-30T00:00:00', issuer_name: 'C=US, O="DigiCert, Inc.", CN=X' },
        { name_value: 'mail.a.com', common_name: null, not_before: '2019-03-01T00:00:00', not_after: '2019-05-30T00:00:00', issuer_name: 'CN=Solo CN' }
    ];
    const SPOTTER = [{ dns_names: ['owa.a.com'], not_before: '2026-11-01T00:00:00Z', not_after: '2027-01-30T00:00:00Z', issuer: { friendly_name: 'Let\'s Encrypt' } }];
    // Un cuerpo por fuente; un número es un error HTTP.
    const sources = ({ crt, spotter }) => vi.fn(async (url) => {
        const body = String(url).includes('crt.sh') ? crt : spotter;
        return typeof body === 'number' ? new Response('', { status: body }) : new Response(JSON.stringify(body));
    });
    const hosts = (f) => f.mock.calls.map(([u]) => new URL(u).host);

    it('sin clave usa solo crt.sh y devuelve los nombres, sin repetir', async () => {
        const fetchImpl = sources({ crt: CRT, spotter: SPOTTER });
        const res = await handleRequest(req('/ct?domain=A.com'), { fetchImpl });
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({ domain: 'a.com', names: ['www.a.com', 'mail.a.com', 'a.com'] });
        expect(hosts(fetchImpl)).toEqual(['crt.sh']);
        expect(new URL(fetchImpl.mock.calls[0][0]).searchParams.get('q')).toBe('%.a.com');
    });

    it('con clave pregunta antes a Certspotter, y a crt.sh si falla o viene vacío', async () => {
        const ok = sources({ crt: CRT, spotter: SPOTTER });
        expect((await lookupCt('a.com', false, { fetchImpl: ok, certspotterKey: 'k' })).names).toEqual(['owa.a.com']);
        expect(ok.mock.calls[0][1].headers.Authorization).toBe('Bearer k');
        for (const spotter of [429, []]) {
            const f = sources({ crt: CRT, spotter });
            expect((await lookupCt('a.com', false, { fetchImpl: f, certspotterKey: 'k' })).names).toContain('mail.a.com');
            expect(hosts(f)).toEqual(['api.certspotter.com', 'crt.sh']);
        }
    });

    it('exact: certificados del más reciente al más antiguo y desde cuándo los hay', async () => {
        const fetchImpl = sources({ crt: [...CRT].reverse(), spotter: SPOTTER });
        const body = await lookupCt('a.com', true, { fetchImpl, certspotterKey: 'k' });
        expect(body.certs.map(c => c.issuer)).toEqual(['DigiCert, Inc.', 'Solo CN']);
        expect(body.firstSeen).toBe('2019-03-01T00:00:00');
        // Certspotter no guarda el historial: sin fecha del primero.
        const sinCrt = await lookupCt('a.com', true, { fetchImpl: sources({ crt: 502, spotter: SPOTTER }), certspotterKey: 'k' });
        expect(sinCrt).toEqual({ domain: 'a.com', certs: [{ notBefore: '2026-11-01T00:00:00Z', notAfter: '2027-01-30T00:00:00Z', issuer: 'Let\'s Encrypt' }], firstSeen: null });
    });

    it('si no contesta ninguna fuente es 502 y no se cachea; "sin certificados" sí es una respuesta', async () => {
        const cache = { match: vi.fn(async () => undefined), put: vi.fn() };
        expect((await handleRequest(req('/ct?domain=a.com'), { fetchImpl: sources({ crt: 502 }), cache })).status).toBe(502);
        expect((await handleRequest(req('/ct?domain=a.com'), { fetchImpl: sources({ crt: { error: 'x' } }), cache })).status).toBe(502);
        expect(cache.put).not.toHaveBeenCalled();
        const empty = await handleRequest(req('/ct?domain=a.com'), { fetchImpl: sources({ crt: [] }), cache });
        expect(await empty.json()).toEqual({ domain: 'a.com', names: [] });
        // Y se cachea menos tiempo que una respuesta con datos.
        expect(empty.headers.get('Cache-Control')).toBe('public, max-age=3600');
    });
});
