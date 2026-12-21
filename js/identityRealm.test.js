// getIdentityRealm: la consulta al Worker de la app (worker/realm.js) que pregunta a
// Microsoft cómo inicia sesión un dominio. Un fallo nunca es un veredicto.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { getIdentityRealm } from './api.js';
import { APP_SERVICE_URL } from './settings.js';

const reply = (status, body) => vi.fn(async () => ({ ok: status < 400, status, json: async () => body }));

describe('getIdentityRealm', () => {
    afterEach(() => vi.restoreAllMocks());

    it('pregunta al Worker propio, sin credenciales ni Referer, y devuelve solo los campos conocidos', async () => {
        global.fetch = reply(200, {
            domain: 'adobe.com', namespaceType: 'Federated', consumer: false,
            authUrl: 'https://adobe.okta.com/app/office365/x/sso/wsfed/passive', protocol: 'WSTrust',
            brand: 'Adobe', seamlessSso: false, cloud: 'microsoftonline.com', extra: 'ignorado'
        });
        await expect(getIdentityRealm('adobe.com')).resolves.toEqual({
            status: 'ok', namespaceType: 'Federated', consumer: false,
            authUrl: 'https://adobe.okta.com/app/office365/x/sso/wsfed/passive', protocol: 'WSTrust', brand: 'Adobe', seamlessSso: false
        });
        const [url, init] = global.fetch.mock.calls[0];
        expect(url).toBe(`${APP_SERVICE_URL}/realm?domain=adobe.com`);
        expect(APP_SERVICE_URL).toMatch(/^https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$/);
        expect(init).toMatchObject({ credentials: 'omit', referrerPolicy: 'no-referrer' });
    });

    it('tipos raros se normalizan', async () => {
        global.fetch = reply(200, { namespaceType: 'Managed', consumer: 'yes', authUrl: 5, protocol: null, brand: {}, seamlessSso: 'true' });
        await expect(getIdentityRealm('acme.com')).resolves.toEqual({
            status: 'ok', namespaceType: 'Managed', consumer: false, authUrl: null, protocol: null, brand: null, seamlessSso: false
        });
    });

    it('error HTTP, JSON roto, respuesta desconocida o red caída: no disponible', async () => {
        global.fetch = reply(502, { error: 'upstream_error' });
        await expect(getIdentityRealm('acme.com')).resolves.toEqual({ status: 'unavailable' });
        global.fetch = vi.fn(async () => ({ ok: true, status: 200, json: async () => { throw new Error('bad'); } }));
        await expect(getIdentityRealm('acme.com')).resolves.toEqual({ status: 'unavailable' });
        global.fetch = reply(200, { namespaceType: 'Otro' });
        await expect(getIdentityRealm('acme.com')).resolves.toEqual({ status: 'unavailable' });
        global.fetch = vi.fn(async () => { throw new TypeError('Failed to fetch'); });
        await expect(getIdentityRealm('acme.com')).resolves.toEqual({ status: 'unavailable' });
    });

    it('no consulta nada para un dominio no válido, y respeta la cancelación', async () => {
        global.fetch = vi.fn();
        await expect(getIdentityRealm('no valido')).resolves.toEqual({ status: 'unavailable' });
        expect(global.fetch).not.toHaveBeenCalled();
        const ctrl = new AbortController();
        global.fetch = vi.fn(async () => { ctrl.abort(); throw new DOMException('aborted', 'AbortError'); });
        await expect(getIdentityRealm('acme.com', { signal: ctrl.signal })).rejects.toMatchObject({ name: 'AbortError' });
    });
});
