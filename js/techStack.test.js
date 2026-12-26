// @vitest-environment jsdom
import { describe, it, expect, beforeEach } from 'vitest';
import { buildTechStack, detectDmarcTools } from './techStack.js';
import { renderTechStackPanel } from './ui/techStackPanel.js';
import { analyze, calculateScoreAndFindings } from './analyzer.js';
import { classifyIdentity } from './identity.js';

describe('techStack (lógica pura)', () => {
    it('devuelve vacío ante null o resultado sin servicios conocidos', () => {
        expect(buildTechStack(null)).toEqual({ groups: [], total: 0, dmarcTools: [] });
        expect(detectDmarcTools(null)).toEqual([]);
        const empty = analyze([], null, null, { domain: 'empty.example' });
        expect(buildTechStack(empty)).toEqual({ groups: [], total: 0, dmarcTools: [] });
    });

    it('consolida y deduplica proveedores en las 6 áreas de negocio con sus fuentes', () => {
        const result = analyze(
            [
                { priority: 10, host: 'aspmx.l.google.com' },
                { priority: 20, host: '4tpefj55u76c.fips.mail-manager-smtp.us-east-1.on.aws' },
                { priority: 32767, host: 'ms24241164.msv1.invalid' }
            ],
            'v=spf1 include:_spf.google.com include:sendgrid.net include:_spf.docusign.net include:spf.salesforce.com include:powerspf.com include:unknown-vendor.example ~all',
            'v=DMARC1; p=reject; rua=mailto:d@dmarc.valimail.com,mailto:x@dmarcian.com',
            {
                domain: 'sonatype.com',
                txtVerifications: [
                    { name: 'Okta', category: 'other', stack: 'identity_security', record: 'okta-verification=1' },
                    { name: 'CrowdStrike', category: 'other', stack: 'identity_security', record: 'crowdstrike-domain-verification=1' },
                    { name: 'GitHub', category: 'other', stack: 'cloud_infra', record: 'github-domain-verification=1' },
                    { name: 'Cisco Webex / Control Hub (verificación de dominio)', category: 'other', record: 'cisco-ci-domain-verification=1' },
                    { name: 'Stripe', category: 'other', record: 'stripe-verification=1' },
                    { name: 'Microsoft 365', category: 'email', record: 'MS=ms1234' },
                    { name: 'KnowBe4', category: 'other', record: 'knowbe4-site-verification=1' },
                    { name: 'Cloudflare', category: 'other', record: 'cloudflare-verify=1' }
                ],
                nsProvider: { name: 'Cloudflare', hint: null, ns: 'ns1.cloudflare.com' },
                tlsrptReporters: [{ uri: 'mailto:tls@google.com', reporter: 'Google' }]
            }
        );
        result.identity = classifyIdentity({
            status: 'ok',
            namespaceType: 'Federated',
            authUrl: 'https://sonatype.okta.com/app/office365/x/sso'
        }, ['duo_sso_verification=1']);
        result.awarenessResult = { detectedVendors: [{ displayName: 'KnowBe4 (KSAT)', score: 0.9, level: 'alta', evidence: [] }] };
        result.icesList = [{ name: 'Abnormal Security', score: 0.35, level: 'baja', evidence: [] }];

        expect(detectDmarcTools(result)).toEqual(['Valimail', 'Dmarcian', 'PowerDMARC']);

        const stack = buildTechStack(result);
        const byGroup = Object.fromEntries(stack.groups.map(g => [g.id, g.items]));

        expect(byGroup.email_security.map(i => i.name)).toEqual(
            expect.arrayContaining(['Valimail', 'Dmarcian', 'PowerDMARC', 'Google', 'KnowBe4', 'Abnormal Security'])
        );
        // KnowBe4 (KSAT) de Awareness + KnowBe4 de TXT quedan unificados en una sola entrada.
        const kb4 = byGroup.email_security.find(i => i.name === 'KnowBe4');
        expect(kb4.sources).toEqual(['awareness', 'txt']);
        expect(byGroup.email_security.filter(i => i.name.includes('KnowBe4'))).toHaveLength(1);
        expect(byGroup.email_security.find(i => i.name === 'Abnormal Security').possible).toBe(true);

        const aws = byGroup.email_platform.find(i => i.name === 'Amazon SES Mail Manager');
        expect(aws).toMatchObject({ fips: true, sources: ['mx'] });
        const m365 = byGroup.email_platform.find(i => i.name === 'Microsoft 365');
        expect(m365.sources).toEqual(expect.arrayContaining(['mx_verify', 'txt']));
        const gws = byGroup.email_platform.find(i => i.name === 'Google Workspace');
        expect(gws.sources).toEqual(expect.arrayContaining(['mx', 'mailbox', 'spf']));
        // Los SPF desconocidos no deben ensuciar el Tech Stack
        expect(JSON.stringify(stack.groups)).not.toContain('unknown-vendor');

        // Okta llega por SSO y TXT y queda deduplicado en una sola entrada con ambas fuentes
        const okta = byGroup.identity_security.find(i => i.name === 'Okta');
        expect(okta.sources).toEqual(['sso', 'txt']);
        expect(byGroup.identity_security.map(i => i.name)).toContain('CrowdStrike');
        expect(byGroup.identity_security.map(i => i.name)).toContain('Duo Security (Cisco)');

        // Webex normalizado + DocuSign desde SPF
        expect(byGroup.collaboration.map(i => i.name)).toEqual(expect.arrayContaining(['DocuSign', 'Cisco Webex']));
        expect(byGroup.crm_marketing.map(i => i.name)).toEqual(expect.arrayContaining(['Salesforce', 'Stripe']));
        // Añade test para SEG solo-SPF (out-of-path) y filtrado de Google/Apple Search Console genéricos
        expect(byGroup.cloud_infra.map(i => i.name)).not.toContain('Google');
        expect(byGroup.cloud_infra.map(i => i.name)).not.toContain('Apple');
        const cf = byGroup.cloud_infra.find(i => i.name === 'Cloudflare');
        expect(cf.sources).toEqual(['txt', 'ns']);
        expect(byGroup.cloud_infra.map(i => i.name)).toContain('GitHub');
    });

    it('etiqueta un SEG solo presente en SPF (fuera del MX) con fuente spf y no seg entrante', () => {
        const r = analyze(
            [{ priority: 10, host: 'aspmx.l.google.com' }],
            'v=spf1 include:_spf.google.com include:mailcontrol.com -all',
            'v=DMARC1; p=reject; rua=mailto:dmarc_agg@vali.email,mailto:r@dmarcrua.tmes.trendmicro.eu',
            { domain: 'bbva.example' }
        );
        expect(detectDmarcTools(r)).toEqual(['Valimail', 'Trend Micro']);
        const stack = buildTechStack(r);
        const sec = stack.groups.find(g => g.id === 'email_security').items;
        const fp = sec.find(i => i.name === 'Forcepoint Email Security');
        expect(fp.sources).toEqual(['spf']);

        // Trend Micro como SEG (MX) + DMARC RUA quedan unificados en una sola entrada
        const tm = analyze(
            [{ priority: 10, host: 'acme.in.tmes.trendmicro.eu' }],
            'v=spf1 -all',
            'v=DMARC1; p=reject; rua=mailto:r@dmarcrua.tmes.trendmicro.eu',
            { domain: 'iberdrola.example' }
        );
        const tmSec = buildTechStack(tm).groups.find(g => g.id === 'email_security').items;
        const tmEntries = tmSec.filter(i => i.name.includes('Trend Micro'));
        expect(tmEntries).toHaveLength(1);
        expect(tmEntries[0]).toEqual({ name: 'Trend Micro Email Security', sources: ['seg', 'dmarc_rua'] });
    });

    it('detecta Cloudflare Email Security (cf-emailsecurity.net), Cisco Domain Protection, Statuspage y omite hosts IdP desconocidos si hay IdP reconocido', () => {
        const r = analyze(
            [{ priority: 10, host: 'mxa.global.inbound.cf-emailsecurity.net' }],
            'v=spf1 include:stspg-customer.com include:spf1.mcsv.net -all',
            'v=DMARC1; p=reject; rua=mailto:acme@rua.dmp.cisco.com',
            { domain: 'cf-client.example' }
        );
        r.identity = classifyIdentity(null, [
            'DirectFedAuthUrl=https://sso.cf-client.example/saml',
            'DirectFedAuthUrl=https://sso.fedcf.example/idp/SSO.saml2'
        ]);

        expect(detectDmarcTools(r)).toEqual(['Cisco Domain Protection']);
        const stack = buildTechStack(r);
        const byGroup = Object.fromEntries(stack.groups.map(g => [g.id, g.items]));

        expect(byGroup.email_security).toEqual(expect.arrayContaining([
            { name: 'Cloudflare Email Security (Area 1)', sources: ['ices'] },
            { name: 'Cisco Domain Protection', sources: ['dmarc_rua'] }
        ]));
        expect(byGroup.crm_marketing).toEqual(expect.arrayContaining([
            { name: 'Mailchimp', sources: ['spf'] }
        ]));
        expect(byGroup.cloud_infra).toEqual(expect.arrayContaining([
            { name: 'Atlassian Statuspage', sources: ['spf'] }
        ]));
        expect(byGroup.identity_security).toEqual([
            { name: 'PingFederate', sources: ['dns_idp'] }
        ]);
    });

    it('añade Microsoft Entra ID cuando el inicio de sesión es Managed', () => {
        const result = analyze(
            [{ priority: 0, host: 'acme-com.mail.protection.outlook.com' }],
            'v=spf1 include:spf.protection.outlook.com -all',
            'v=DMARC1; p=reject',
            { domain: 'acme.com' }
        );
        result.identity = classifyIdentity({ status: 'ok', namespaceType: 'Managed' });
        const stack = buildTechStack(result);
        const idGroup = stack.groups.find(g => g.id === 'identity_security');
        expect(idGroup.items).toEqual([{ name: 'Microsoft Entra ID', sources: ['sso'] }]);
    });
});

describe('renderTechStackPanel (jsdom)', () => {
    beforeEach(() => {
        localStorage.setItem('lang', 'es');
        document.body.innerHTML = '<span id="techstack-badge"></span><div id="techstack-body"></div>';
    });

    it('muestra estado vacío cuando no hay tecnologías detectadas', () => {
        renderTechStackPanel(analyze([], null, null, { domain: 'empty.example' }));
        expect(document.getElementById('techstack-badge').textContent).toBe('Sin datos');
        expect(document.getElementById('techstack-body').querySelector('.no-data')).not.toBeNull();
    });

    it('pinta grupos, etiquetas FIPS/posible y escapa HTML inyectado', () => {
        const XSS = '<img src=x onerror=alert(1)>';
        const result = analyze(
            [{ priority: 10, host: 'abc.fips.mail-manager-smtp.us-east-1.on.aws' }],
            'v=spf1 -all',
            'v=DMARC1; p=reject; rua=mailto:r@dmarc.valimail.com',
            { domain: 'acme.com', nsProvider: { name: XSS, hint: null, ns: 'ns1.x' } }
        );
        result.scoreCard = calculateScoreAndFindings(result);
        renderTechStackPanel(result);
        const body = document.getElementById('techstack-body');
        expect(body.textContent).toContain('Amazon SES Mail Manager');
        expect(body.textContent).toContain('FIPS');
        expect(body.textContent).toContain('Valimail');
        expect(body.querySelector('img')).toBeNull();
        expect(body.textContent).toContain(XSS);
        expect(document.getElementById('techstack-badge').textContent).toContain('tecnologías');
    });
});
