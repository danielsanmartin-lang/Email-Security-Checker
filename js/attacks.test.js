import { describe, it, expect } from 'vitest';
import { assessSpoofing, assessLikelyAttacks } from './attacks.js';
import { analyze } from './analyzer.js';
import { classifyIdentity } from './identity.js';

const withDmarc = (dmarcRaw, extra = {}) => analyze([{ priority: 10, host: 'mx.acme.com' }], 'v=spf1 -all', dmarcRaw, { domain: 'acme.com', ...extra });
const ids = (r) => r.items.map(i => `${i.id}:${i.level}`);

describe('assessSpoofing', () => {
    it.each([
        [null, 'missing', 'high'],
        ['v=DMARC1; p=none; rua=mailto:d@acme.com', 'monitor', 'high'],
        ['v=DMARC1; p=reject; t=y', 'quarantine', 'medium'],
        ['v=DMARC1; p=quarantine', 'quarantine', 'medium'],
        ['v=DMARC1; p=reject; pct=50', 'partial', 'medium'],
        ['v=DMARC1; p=reject; sp=none', 'subdomains_sp', 'medium'],
        ['v=DMARC1; p=reject; np=none', 'subdomains_np', 'medium'],
        ['v=DMARC1; p=reject', 'protected', 'low'],
        ['v=DMARC1; p=rechazar; rua=mailto:d@acme.com', 'invalid', 'high']
    ])('%s → %s', (raw, state, level) => {
        expect(assessSpoofing(withDmarc(raw))).toMatchObject({ state, level });
    });

    it('pct parcial lleva el porcentaje', () => {
        expect(assessSpoofing(withDmarc('v=DMARC1; p=reject; pct=30')).pct).toBe(30);
    });

    it('un fallo de consulta no es una respuesta; varios registros se descartan', () => {
        expect(assessSpoofing(withDmarc(null, { dmarcUnavailable: true }))).toEqual({ state: 'unknown', level: 'unknown' });
        expect(assessSpoofing(null).state).toBe('unknown');
        const multi = withDmarc('v=DMARC1; p=reject', { dmarcData: { record: 'v=DMARC1; p=reject', records: ['a', 'b'], multiple: true } });
        expect(assessSpoofing(multi).state).toBe('invalid');
    });
});

describe('assessLikelyAttacks', () => {
    it('ordena por gravedad y explica cada ataque con su prueba', () => {
        const result = withDmarc('v=DMARC1; p=none', {
            txtVerifications: [{ name: 'DocuSign' }, { name: 'Atlassian' }, { name: 'Zoom' }, { name: 'Cisco Webex / Control Hub (verificación de dominio)' }, { name: 'Slack' }, { name: 'Dropbox' }]
        });
        result.identity = classifyIdentity({ status: 'ok', namespaceType: 'Federated', authUrl: 'https://acme.okta.com/app/office365/x/sso/wsfed/passive' });
        result.lookalikeResult = { checked: 10, found: [], unresolved: 0 };
        const r = assessLikelyAttacks(result);
        expect(ids(r)).toEqual([
            'spoof_domain:high', 'idp_okta:high',
            'lure_document:medium', 'lure_fileshare:medium', 'lure_atlassian:medium', 'lure_meeting:medium', 'lure_collab:medium'
        ]);
        expect(r.items[0].evidence).toEqual([{ key: 'dmarc_monitor', vars: {} }]);
        expect(r.items[1].evidence).toEqual([{ key: 'realm_federated', vars: { host: 'acme.okta.com' } }]);
        // Zoom y el token de Control Hub: Webex sale una sola vez.
        expect(r.items.find(i => i.id === 'lure_meeting').vars.services).toEqual(['Zoom', 'Webex']);
        expect(r.pendingLookalikes).toBe(false);
    });

    it('proveedores con ataque propio, el genérico y la deducción por plataforma', () => {
        const base = () => withDmarc('v=DMARC1; p=reject');
        const fed = (url) => { const r = base(); r.identity = classifyIdentity({ status: 'ok', namespaceType: 'Federated', authUrl: url }); return r; };
        expect(ids(assessLikelyAttacks(fed('https://sts.acme.com/adfs/ls/')))).toContain('idp_adfs:high');
        expect(ids(assessLikelyAttacks(fed('https://x.sso.duosecurity.com/ws')))).toContain('idp_duo:high');
        expect(ids(assessLikelyAttacks(fed('https://accounts.google.com/o/saml2')))).toContain('idp_google:high');
        const generic = assessLikelyAttacks(fed('https://login.acme.com/sso')).items.find(i => i.id === 'idp_generic');
        expect(generic.vars).toEqual({ idp: 'login.acme.com', host: 'login.acme.com' });

        const managed = base();
        managed.identity = classifyIdentity({ status: 'ok', namespaceType: 'Managed' });
        expect(assessLikelyAttacks(managed).items.find(i => i.id === 'm365_phish').evidence[0].key).toBe('realm_managed');

        // Dado de alta en un tenant de Microsoft pero con el correo en Google: manda el buzón.
        const managedGoogle = base();
        managedGoogle.identity = classifyIdentity({ status: 'ok', namespaceType: 'Managed', brand: 'Acme' });
        managedGoogle.mailHosting = { platform: 'google' };
        const mg = assessLikelyAttacks(managedGoogle);
        expect(ids(mg)).toContain('google_phish:high');
        expect(ids(mg).some(x => x.startsWith('m365_phish'))).toBe(false);
        expect(mg.items.find(i => i.id === 'google_phish').evidence[0].key).toBe('platform_google');

        // Correo en servidor propio: el tenant existe, pero el ataque baja a probabilidad media.
        const managedOwn = base();
        managedOwn.identity = classifyIdentity({ status: 'ok', namespaceType: 'Managed' });
        managedOwn.mailHosting = { platform: 'own' };
        expect(ids(assessLikelyAttacks(managedOwn))).toContain('m365_phish:medium');
        managedOwn.mailHosting = { platform: 'unknown' };
        expect(ids(assessLikelyAttacks(managedOwn))).toContain('m365_phish:high');

        const m365 = base();
        m365.mailHosting = { platform: 'm365' };
        expect(assessLikelyAttacks(m365).items.find(i => i.id === 'm365_phish').evidence[0].key).toBe('platform_m365');
        const google = base();
        google.mailHosting = { platform: 'google' };
        expect(ids(assessLikelyAttacks(google))).toContain('google_phish:high');
    });

    it('un proveedor que solo publica el DNS es probabilidad media', () => {
        const r = withDmarc('v=DMARC1; p=reject');
        r.identity = classifyIdentity(null, ['DirectFedAuthUrl=https://acme.okta.com/app/x/sso/saml']);
        const item = assessLikelyAttacks(r).items.find(i => i.id === 'idp_dns');
        expect(item).toMatchObject({ level: 'medium', vars: { idp: 'Okta', host: 'acme.okta.com' } });
        expect(item.evidence[0]).toEqual({ key: 'dns_idp', vars: { source: 'directfed', host: 'acme.okta.com' } });
    });

    it('dominios parecidos: el de riesgo alto manda; mientras se buscan, la lista puede crecer', () => {
        const r = withDmarc('v=DMARC1; p=reject');
        expect(assessLikelyAttacks(r).pendingLookalikes).toBe(true);
        r.lookalikeResult = {
            checked: 5, unresolved: 0,
            found: [
                { domain: 'acme-sa.com', kind: 'mx', technique: 'addition', mx: ['mx.acme-sa.com'], spf: 'v=spf1 a -all', age: { status: 'new', days: 5 } },
                { domain: 'acrne.com', kind: 'mx', technique: 'homoglyph', mx: ['mx.acrne.com'], spf: 'v=spf1 a -all', age: { status: 'checking' } }
            ]
        };
        const out = assessLikelyAttacks(r);
        expect(out.items.find(i => i.id === 'lookalike_fraud')).toMatchObject({ level: 'high', vars: { domains: expect.arrayContaining(['acme-sa.com']) } });
        expect(assessLikelyAttacks({ ...r, lookalikeResult: null }).pendingLookalikes).toBe(false);
    });

    it('subdominios abiertos y dominio protegido', () => {
        expect(ids(assessLikelyAttacks(withDmarc('v=DMARC1; p=reject; sp=none')))).toEqual(['spoof_subdomain:medium']);
        expect(assessLikelyAttacks(withDmarc('v=DMARC1; p=reject')).items).toEqual([]);
        expect(assessLikelyAttacks(null)).toEqual({ items: [], pendingLookalikes: false });
    });

    it('añade bypass de SEG (alta), subdomain takeover confirmado (alta) y omite wildcard_saas', () => {
        const r = analyze(
            [{ priority: 10, host: 'mxa.pphosted.com' }, { priority: 20, host: 'acme-com.mail.protection.outlook.com' }],
            'v=spf1 -all',
            'v=DMARC1; p=reject',
            { domain: 'acme.com' }
        );
        r.lookalikeResult = { checked: 5, found: [], unresolved: 0 };
        r.mailSubdomains = {
            ctNames: 3, checked: 3, unresolved: 0,
            found: [
                { name: 'shop.acme.com', sends: false, receives: false, cname: 'acme.myshopify.com', danglingCname: true, takeoverProvider: 'Shopify', takeoverState: 'dangling' },
                { name: 'dl-staging.acme.com', sends: false, receives: false, cname: 'alb-123456.us-west-1.elb.amazonaws.com', danglingCname: true, takeoverProvider: null, takeoverState: 'dangling' },
                { name: 'docs.acme.com', sends: false, receives: false, cname: 'acme.github.io', danglingCname: false, takeoverProvider: 'GitHub Pages', takeoverState: 'wildcard_saas' }
            ]
        };
        const out = assessLikelyAttacks(r);
        expect(ids(out)).toEqual(['seg_bypass:high', 'subdomain_takeover:high', 'm365_phish:high']);
        expect(out.items[0].vars.hosts).toEqual(['acme-com.mail.protection.outlook.com']);
        expect(out.items[1].vars.subdomains).toEqual(['shop.acme.com']);
        expect(out.items[1].evidence[0].vars.targets).toEqual(['acme.myshopify.com']);
    });

    it('detecta subdominios con correo suplantables sin duplicar si el raíz ya lo es', () => {
        const protectedRoot = withDmarc('v=DMARC1; p=reject');
        protectedRoot.mailSubdomains = {
            ctNames: 2, checked: 1, unresolved: 0,
            found: [{ name: 'news.acme.com', sends: true, receives: false, policy: 'none', spoofable: true }]
        };
        expect(ids(assessLikelyAttacks(protectedRoot))).toContain('spoof_mail_subdomain:medium');

        const openRoot = withDmarc('v=DMARC1; p=none');
        openRoot.mailSubdomains = protectedRoot.mailSubdomains;
        expect(ids(assessLikelyAttacks(openRoot))).toContain('spoof_domain:high');
        expect(ids(assessLikelyAttacks(openRoot))).not.toContain('spoof_mail_subdomain:medium');
    });

    it('detecta SPF PermError (múltiple, sintaxis, include roto, >2 voids, >10 lookups)', () => {
        const multi = withDmarc('v=DMARC1; p=reject', { spfData: { record: 'v=spf1 -all', records: ['v=spf1 -all', 'v=spf1 ~all'], multiple: true } });
        expect(assessLikelyAttacks(multi).items.find(i => i.id === 'spf_permerror').evidence[0].key).toBe('spf_permerror_multiple');

        const syntax = analyze([{ priority: 10, host: 'mx.acme.com' }], 'v=spf1 inclde:x.com -all', 'v=DMARC1; p=reject', { domain: 'acme.com' });
        expect(assessLikelyAttacks(syntax).items.find(i => i.id === 'spf_permerror').evidence[0].key).toBe('spf_permerror_syntax');

        const broken = withDmarc('v=DMARC1; p=reject');
        broken.spfTree = { domain: 'acme.com', lookups: 1, children: [{ type: 'include', target: 'dead.example', tree: { domain: 'dead.example', lookups: 0, error: 'no_spf_record', children: [] } }] };
        expect(assessLikelyAttacks(broken).items.find(i => i.id === 'spf_permerror').evidence[0].key).toBe('spf_permerror_broken');

        const voids = withDmarc('v=DMARC1; p=reject');
        voids.spfTree = { domain: 'acme.com', lookups: 3, children: [{ type: 'a', target: 'a.x', void: true }, { type: 'a', target: 'b.x', void: true }, { type: 'a', target: 'c.x', void: true }] };
        expect(assessLikelyAttacks(voids).items.find(i => i.id === 'spf_permerror').evidence[0].key).toBe('spf_permerror_voids');

        const over = withDmarc('v=DMARC1; p=reject');
        over.spfLookups = 12;
        expect(assessLikelyAttacks(over).items.find(i => i.id === 'spf_permerror').evidence[0].key).toBe('spf_permerror_lookups');
    });

    it('añade los nuevos señuelos B2B (ITSM, RRHH, DevOps y colaboración ampliada)', () => {
        const r = withDmarc('v=DMARC1; p=reject', {
            txtVerifications: [{ name: 'ServiceNow' }, { name: 'Workday' }, { name: 'GitHub' }, { name: 'Linear' }]
        });
        expect(ids(assessLikelyAttacks(r))).toEqual([
            'lure_collab:medium', 'lure_itsm:medium', 'lure_hr:medium', 'lure_devops:medium'
        ]);
    });
});
