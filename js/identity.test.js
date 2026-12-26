import { describe, it, expect } from 'vitest';
import { identifyIdp, idpHintsFromTxt, classifyIdentity } from './identity.js';

const ok = (extra) => ({ status: 'ok', namespaceType: 'Managed', consumer: false, authUrl: null, protocol: null, brand: null, seamlessSso: false, ...extra });

describe('identifyIdp', () => {
    it('reconoce los proveedores en la nube por su dominio, con la organización si la hay', () => {
        expect(identifyIdp('https://adobe.okta.com/app/office365/x/sso/wsfed/passive')).toMatchObject({ id: 'okta', name: 'Okta', host: 'adobe.okta.com', tenant: 'adobe', selfHosted: false });
        expect(identifyIdp('https://sso-dbbfec7f.sso.duosecurity.com/ws/sp/X/passive')).toMatchObject({ id: 'duo', tenant: null });
        expect(identifyIdp('acme.onelogin.com')).toMatchObject({ id: 'onelogin', tenant: 'acme' });
        expect(identifyIdp('https://accounts.google.com/o/saml2/idp?idpid=x')).toMatchObject({ id: 'google' });
        expect(identifyIdp('https://cloudflare-security.cloudflareaccess.com/cdn-cgi/access/sso/saml/x')).toMatchObject({ id: 'cloudflare_access', tenant: 'cloudflare-security' });
    });

    it('un nombre que solo CONTIENE el dominio del proveedor no cuenta', () => {
        expect(identifyIdp('https://notokta.com/x').id).toBe('unknown');
        expect(identifyIdp('https://okta.com.evil.example/x').id).toBe('unknown');
    });

    it('reconoce por la ruta estándar los que se instalan en un servidor propio', () => {
        expect(identifyIdp('https://sts.acme.com/adfs/ls/')).toMatchObject({ id: 'adfs', selfHosted: true, byPath: true, host: 'sts.acme.com' });
        expect(identifyIdp('https://sso.shell.com/idp/eyJ2c2lk/prp.wsf')).toMatchObject({ id: 'pingfederate', byPath: true });
        expect(identifyIdp('https://idp.acme.com:443/idp/profile/SAML2/POST/SSO')).toMatchObject({ id: 'shibboleth' });
        expect(identifyIdp('https://login.acme.com/realms/corp/protocol/saml')).toMatchObject({ id: 'keycloak' });
    });

    it('un host propio sin ruta reconocible queda como desconocido, y la basura es null', () => {
        expect(identifyIdp('https://login.acme.com/sso')).toEqual({ id: 'unknown', name: null, host: 'login.acme.com', tenant: null, selfHosted: false, byPath: false });
        expect(identifyIdp('')).toBeNull();
        expect(identifyIdp(null)).toBeNull();
        expect(identifyIdp('http://[::1')).toBeNull();
        expect(identifyIdp('localhost')).toBeNull();
    });
});

describe('idpHintsFromTxt', () => {
    it('lee DirectFedAuthUrl, zoomadn y duo_sso_verification, sin repetir proveedor', () => {
        const hints = idpHintsFromTxt([
            'v=spf1 -all',
            'DirectFedAuthUrl=https://acme.okta.com/app/acme_x_1/exk1/sso/saml',
            'DirectFedAuthUrl=https://acme.okta.com/app/acme_y_1/exk2/sso/saml',
            'v=zoomadn us.zoom.idp.commercial=acme.okta.com',
            'duo_sso_verification=abc',
            'duo_sso_verification=def'
        ]);
        expect(hints).toEqual([
            expect.objectContaining({ id: 'okta', host: 'acme.okta.com', source: 'directfed' }),
            expect.objectContaining({ id: 'duo', host: null, source: 'duo_txt' })
        ]);
    });

    it('un zoomadn con otro proveedor cuenta aparte; sin TXT, nada', () => {
        expect(idpHintsFromTxt(['v=zoomadn us.zoom.idp.commercial=acme.onelogin.com'])).toEqual([expect.objectContaining({ id: 'onelogin', source: 'zoom' })]);
        expect(idpHintsFromTxt(['DirectFedAuthUrl=no-es-una-url'])).toEqual([]);
        expect(idpHintsFromTxt(undefined)).toEqual([]);
    });
});

describe('classifyIdentity', () => {
    it('gestionado: con Seamless SSO y el nombre de la organización', () => {
        const r = classifyIdentity(ok({ brand: 'Operadora', seamlessSso: true }));
        expect(r).toMatchObject({ realm: 'managed', m365Idp: null, idp: null, brand: 'Operadora', seamlessSso: true, protocol: null });
    });

    it('federado: el proveedor de Microsoft manda sobre el del DNS', () => {
        const r = classifyIdentity(
            ok({ namespaceType: 'Federated', authUrl: 'https://adobe.okta.com/app/office365/x/sso/wsfed/passive', protocol: 'WSTrust', brand: 'Adobe' }),
            ['duo_sso_verification=x']
        );
        expect(r.realm).toBe('federated');
        expect(r.m365Idp).toMatchObject({ id: 'okta', source: 'realm' });
        expect(r.idp).toMatchObject({ id: 'okta', source: 'realm' });
        expect(r.dnsHints).toEqual([expect.objectContaining({ id: 'duo' })]);
        expect(r.protocol).toBe('WSTrust');
    });

    it('federado sin URL: proveedor desconocido, nunca un hueco', () => {
        expect(classifyIdentity(ok({ namespaceType: 'Federated' })).m365Idp).toMatchObject({ id: 'unknown', host: null });
    });

    it('sin consulta, fallida, de consumo o fuera de Microsoft 365: solo queda el DNS', () => {
        const txt = ['DirectFedAuthUrl=https://acme.okta.com/app/x/sso/saml'];
        expect(classifyIdentity(null, txt)).toMatchObject({ realm: 'off', idp: { id: 'okta', source: 'directfed' } });
        expect(classifyIdentity({ status: 'unavailable' })).toMatchObject({ realm: 'unavailable', idp: null });
        expect(classifyIdentity(ok({ namespaceType: 'Federated', consumer: true, brand: 'Windows Live' }))).toMatchObject({ realm: 'consumer', brand: null, m365Idp: null });
        expect(classifyIdentity(ok({ namespaceType: 'Unknown', brand: 'x' }))).toMatchObject({ realm: 'not_m365', brand: null });
    });

    it('un DirectFedAuthUrl hacia Entra no se presenta como proveedor externo', () => {
        const r = classifyIdentity(null, ['DirectFedAuthUrl=https://login.microsoftonline.com/x/saml2']);
        expect(r.dnsHints).toEqual([expect.objectContaining({ id: 'entra' })]);
        expect(r.idp).toBeNull();
    });

    it('prioriza un IdP reconocido en DNS frente a un host desconocido', () => {
        const r = classifyIdentity(null, [
            'DirectFedAuthUrl=https://sso.acme.com/saml',
            'DirectFedAuthUrl=https://sso.fedacme.com/idp/SSO.saml2'
        ]);
        expect(r.dnsHints).toHaveLength(2);
        expect(r.idp).toMatchObject({ id: 'pingfederate', host: 'sso.fedacme.com', source: 'directfed' });
    });
});
