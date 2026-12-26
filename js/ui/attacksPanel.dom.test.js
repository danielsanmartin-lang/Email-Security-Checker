// @vitest-environment jsdom
//
// v5.4 en pantalla y en el informe: ataques más probables, tarjeta de suplantación e
// inicio de sesión. Lo que importa es que cada afirmación lleve su prueba y que un dato
// que falta no se presente como una respuesta.
import { describe, it, expect, beforeEach, beforeAll } from 'vitest';
import { renderAttacksPanel } from './attacksPanel.js';
import { renderProviderPanel } from './mxPanel.js';
import { renderDmarcPanel } from './dmarcPanel.js';
import { analyze, calculateScoreAndFindings } from '../analyzer.js';
import { classifyIdentity } from '../identity.js';
import { identityView, spoofingView, attacksView } from '../viewmodel.js';
import { generateReportHTML, generateReportMarkdown } from '../export.js';
import { state } from '../state.js';
import { translations, ensureLanguage } from '../i18n.js';

const t = translations.es;
const XSS = '<img src=x onerror=alert(1)>';

function result(dmarcRaw, extra = {}) {
    const r = analyze([{ priority: 10, host: 'mx.acme.com' }], 'v=spf1 -all', dmarcRaw, { domain: 'acme.com', ...extra });
    r.spfLookups = 0;
    r.spfTree = null;
    r.dkimRecords = { records: [], errors: [] };
    r.bimiRecord = null;
    r.rblResults = [];
    r.awarenessResult = null;
    r.scoreCard = calculateScoreAndFindings(r);
    return r;
}
const okta = () => classifyIdentity({ status: 'ok', namespaceType: 'Federated', authUrl: 'https://acme.okta.com/app/office365/x/sso/wsfed/passive', brand: 'Acme', protocol: 'WSTrust' });

beforeAll(async () => { await ensureLanguage('en'); await ensureLanguage('de'); });
beforeEach(() => { localStorage.setItem('lang', 'es'); });

describe('panel de posibles ataques', () => {
    it('pinta cada ataque con su nivel y su prueba, y la insignia cuenta los de prioridad alta', () => {
        document.body.innerHTML = '<span id="attacks-badge"></span><div id="attacks-body"></div>';
        const r = result('v=DMARC1; p=none', { txtVerifications: [{ name: 'DocuSign' }] });
        r.identity = okta();
        r.lookalikeResult = { checked: 3, found: [], unresolved: 0 };
        renderAttacksPanel(r, 'acme.com');
        const body = document.getElementById('attacks-body');
        expect(body.querySelectorAll('.attack-item')).toHaveLength(3);
        expect(body.textContent).toContain(t.attack_idp_okta_title);
        expect(body.textContent).toContain('acme.okta.com');
        expect(body.textContent).toContain(t.attack_ev_dmarc_monitor);
        expect(body.textContent).toContain(t.attacks_intro);
        expect(body.textContent).not.toContain(t.attacks_pending_lookalikes);
        const badge = document.getElementById('attacks-badge');
        expect(badge.textContent).toBe('2 de prioridad alta');
        expect(badge.className).toContain('panel__badge--danger');
    });

    it('sin ataques lo dice; con los parecidos pendientes avisa de que la lista puede crecer', () => {
        document.body.innerHTML = '<span id="attacks-badge"></span><div id="attacks-body"></div>';
        renderAttacksPanel(result('v=DMARC1; p=reject'), 'acme.com');
        const body = document.getElementById('attacks-body');
        expect(body.textContent).toContain(t.attacks_none);
        expect(body.textContent).toContain(t.attacks_pending_lookalikes);
        expect(document.getElementById('attacks-badge').textContent).toBe(t.attacks_badge_none);
    });

    it('escapa lo que viene de fuera (nombre de host del proveedor)', () => {
        document.body.innerHTML = '<div id="attacks-body"></div>';
        const r = result('v=DMARC1; p=reject');
        r.identity = { realm: 'federated', m365Idp: { id: 'unknown', name: XSS, host: XSS }, dnsHints: [] };
        renderAttacksPanel(r, 'acme.com');
        expect(document.querySelector('#attacks-body img')).toBeNull();
        expect(document.getElementById('attacks-body').textContent).toContain(XSS);
        expect(() => renderAttacksPanel(r, 'acme.com')).not.toThrow();
        document.body.innerHTML = '';
        expect(() => renderAttacksPanel(r, 'acme.com')).not.toThrow();
    });

    it('existe en los tres idiomas', () => {
        const r = analyze(
            [{ priority: 10, host: 'mxa.pphosted.com' }, { priority: 20, host: 'acme-com.mail.protection.outlook.com' }],
            'v=spf1 -all',
            null,
            { domain: 'acme.com', txtVerifications: [{ name: 'Zoom' }, { name: 'Slack' }, { name: 'ServiceNow' }, { name: 'Workday' }, { name: 'GitHub' }] }
        );
        r.spfLookups = 12;
        r.identity = okta();
        r.mailSubdomains = {
            ctNames: 2, checked: 2, unresolved: 0,
            found: [{ name: 'shop.acme.com', sends: false, receives: false, cname: 'acme.myshopify.com', danglingCname: true, takeoverProvider: 'Shopify' }]
        };
        for (const lang of ['es', 'en', 'de']) {
            const v = attacksView(r, 'acme.com', translations[lang], lang);
            for (const it of v.items) {
                expect(it.title, `${lang} ${it.id}`).toBeTruthy();
                expect(it.text, `${lang} ${it.id}`).not.toMatch(/\{[a-z_]+\}/);
                for (const e of it.evidence) expect(e).not.toMatch(/\{[a-z_]+\}|^attack_ev_/);
            }
        }
    });
});

describe('tarjeta de suplantación (panel DMARC)', () => {
    const mount = () => { document.body.innerHTML = '<div id="panel-dmarc"><div class="panel__header"></div></div><div id="dmarc-raw"></div><div id="dmarc-body"></div><div id="dmarc-reporting-body"></div>'; };

    it('sin DMARC: titular en llano, ejemplo con una dirección del propio dominio, límite y solución', () => {
        mount();
        renderDmarcPanel(result(null), 'acme.com');
        const card = document.querySelector('#dmarc-body .spoof-card');
        expect(card.className).toContain('spoof-card--danger');
        expect(card.textContent).toContain('Cualquiera puede enviar correos haciéndose pasar por @acme.com');
        expect(card.textContent).toContain('administracion@acme.com');
        expect(card.textContent).toContain(t.spoof_limit_open);
        expect(card.textContent).toContain(t.spoof_fix_open);
    });

    it('cada estado de DMARC tiene su mensaje', () => {
        const v = (raw) => spoofingView(result(raw), 'acme.com', t);
        expect(v('v=DMARC1; p=quarantine')).toMatchObject({ tone: 'warning', example: '', limit: '', fix: t.spoof_fix_quarantine });
        expect(v('v=DMARC1; p=reject; pct=40').text).toContain('40 %');
        expect(v('v=DMARC1; p=reject; sp=none').text).toContain('facturas.acme.com');
        expect(v('v=DMARC1; p=reject; np=none').title).toBe('acme.com está protegido, pero sus subdominios no');
        expect(v('v=DMARC1; p=reject')).toMatchObject({ tone: 'success', fix: '' });
        expect(spoofingView(result(null, { dmarcUnavailable: true }), 'acme.com', t)).toBeNull();
    });

    it('va encima del detalle técnico también con registro', () => {
        mount();
        renderDmarcPanel(result('v=DMARC1; p=reject'), 'acme.com');
        const body = document.getElementById('dmarc-body');
        expect(body.firstElementChild.className).toContain('spoof-card--success');
    });

    it('se traduce, incluido el buzón del ejemplo', () => {
        expect(spoofingView(result(null), 'acme.com', translations.en).example).toContain('accounts@acme.com');
        expect(spoofingView(result(null), 'acme.com', translations.de).example).toContain('buchhaltung@acme.com');
    });
});

describe('inicio de sesión (panel del proveedor)', () => {
    const base = { provider: 'Microsoft 365', providerIdentified: true, providerSource: { key: 'evidence_mx', arg: 'x' } };
    const mount = () => { document.body.innerHTML = '<div id="provider-body"></div>'; return document.getElementById('provider-body'); };

    it('federado: dice con quién y a qué host, con el nombre de la organización', () => {
        const el = mount();
        renderProviderPanel({ ...base, identity: okta() });
        expect(el.textContent).toContain(t.identity_label);
        expect(el.textContent).toContain('Federado con Okta (acme.okta.com)');
        expect(el.textContent).toContain('Nombre de la organización en Microsoft: Acme');
    });

    it('gestionado: avisa de lo que NO excluye y de Seamless SSO', () => {
        const el = mount();
        renderProviderPanel({ ...base, identity: classifyIdentity({ status: 'ok', namespaceType: 'Managed', seamlessSso: true }) });
        expect(el.textContent).toContain(t.identity_managed);
        expect(el.textContent).toContain(t.identity_limit_note);
        expect(el.textContent).toContain(t.identity_seamless_sso);
    });

    it('en un tenant de Microsoft pero con buzones en Google lo aclara', () => {
        const managed = classifyIdentity({ status: 'ok', namespaceType: 'Managed', brand: 'Acme' });
        const v = identityView(managed, t, 'google');
        expect(v.notes).toContain('Los buzones están en Google Workspace: el dominio está dado de alta en Microsoft, pero quizá solo para otros servicios (Teams, Power BI, Azure…).');
        expect(identityView(managed, t, 'm365').notes.join(' ')).not.toContain('Los buzones');
        expect(identityView(managed, t).notes.join(' ')).not.toContain('Los buzones');
        const el = mount();
        renderProviderPanel({ ...base, mailHosting: { platform: 'google' }, identity: managed });
        expect(el.textContent).toContain('Los buzones están en Google Workspace');
    });

    it('un fallo de la consulta se dice como fallo, y el DNS añade lo que publica', () => {
        const el = mount();
        renderProviderPanel({ ...base, identity: classifyIdentity({ status: 'unavailable' }, ['DirectFedAuthUrl=https://acme.okta.com/app/x/sso/saml']) });
        expect(el.textContent).toContain(t.identity_unavailable);
        expect(el.textContent).toContain(t.identity_dns_hint_label);
        expect(el.textContent).toContain('Okta (acme.okta.com)');
        expect(el.querySelector('.info-block__value--muted')).not.toBeNull();
    });

    it('sin consulta ni pistas no pinta nada; fuera de Microsoft 365 lo dice', () => {
        expect(identityView(classifyIdentity(null), t)).toBeNull();
        expect(identityView(classifyIdentity({ status: 'ok', namespaceType: 'Federated', consumer: true }), t)).toBeNull();
        expect(identityView(null, t)).toBeNull();
        expect(identityView(classifyIdentity({ status: 'ok', namespaceType: 'Unknown' }), t).value).toBe(t.identity_not_m365);
        expect(identityView(classifyIdentity(null, ['duo_sso_verification=x']), t).value).toBe(t.identity_dns_only);
        const fedUnknown = identityView(classifyIdentity({ status: 'ok', namespaceType: 'Federated', authUrl: 'https://sts.acme.com/adfs/ls' }), t);
        expect(fedUnknown.notes).toContain(t.identity_by_path_note);
        expect(identityView(classifyIdentity({ status: 'ok', namespaceType: 'Federated' }), t).value).toContain('?');
    });
});

describe('informe exportado', () => {
    it('HTML y Markdown llevan la tarjeta de suplantación, los ataques y el inicio de sesión', () => {
        const r = result('v=DMARC1; p=none', { txtVerifications: [{ name: 'Atlassian' }] });
        r.identity = okta();
        r.lookalikeResult = { checked: 1, found: [], unresolved: 0 };
        state.currentResult = r;
        state.currentDomain = 'acme.com';
        const htmlReport = generateReportHTML();
        expect(htmlReport).toContain(t.panel_attacks_title);
        expect(htmlReport).toContain('haciéndose pasar por @acme.com');
        expect(htmlReport).toContain(t.attack_idp_okta_title);
        expect(htmlReport).toContain('Federado con Okta (acme.okta.com)');
        const md = generateReportMarkdown();
        expect(md).toContain(`## ${t.panel_attacks_title}`);
        expect(md).toMatch(/1\. \*\*\[Alta\] /);
        expect(md).toContain(`- **${t.spoof_fix_label}:**`);
        expect(md).toContain(`## ${t.identity_label}`);
    });

    it('sin ataques ni identidad, el informe lo dice sin inventar', () => {
        const r = result('v=DMARC1; p=reject');
        state.currentResult = r;
        state.currentDomain = 'acme.com';
        expect(generateReportHTML()).toContain(t.attacks_none);
        const md = generateReportMarkdown();
        expect(md).toContain(t.attacks_none);
        expect(md).toContain(t.attacks_pending_lookalikes);
        expect(md).not.toContain(`## ${t.identity_label}`);
    });
});
