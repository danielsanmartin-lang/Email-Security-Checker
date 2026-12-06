import { describe, it, expect, vi } from 'vitest';
import worker, { handleRequest, normalizeDomain, trimRealm } from './realm.js';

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

    it('no da CORS a otros orígenes, pero sí al servidor local de desarrollo', async () => {
        const evil = await handleRequest(req('/realm?domain=a.com', { origin: 'https://evil.example' }), { fetchImpl: upstream(FEDERATED) });
        expect(evil.headers.get('Access-Control-Allow-Origin')).toBeNull();
        const local = await handleRequest(req('/realm?domain=a.com', { origin: 'http://localhost:8080' }), { fetchImpl: upstream(FEDERATED) });
        expect(local.headers.get('Access-Control-Allow-Origin')).toBe('http://localhost:8080');
        const none = await handleRequest(req('/realm?domain=a.com', { origin: null }), { fetchImpl: upstream(FEDERATED) });
        expect(none.headers.get('Access-Control-Allow-Origin')).toBeNull();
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
