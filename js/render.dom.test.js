// @vitest-environment jsdom
import { describe, it, expect, beforeEach } from 'vitest';
import { renderResults } from './ui.js';
import { analyze, calculateScoreAndFindings } from './analyzer.js';
import { generateReportHTML, generateReportMarkdown, generateReportJSON } from './export.js';
import { findingTargetPanel, formatTtl } from './viewmodel.js';
import { renderMailSubdomains } from './ui/mailSubdomainsPanel.js';
import { state } from './state.js';
import { saveSettings, DEFAULT_SETTINGS } from './settings.js';

const CONTAINER_IDS = [
    'result-domain', 'result-timestamp', 'result-domain-meta',
    'summary-provider-value', 'summary-security-value', 'summary-dmarc-value', 'summary-dmarc-tool', 'summary-services-value',
    'mx-body', 'mx-count', 'provider-body', 'security-body',
    'spf-raw', 'spf-table-body', 'spf-services-summary', 'spf-tree-body',
    'dmarc-raw', 'dmarc-body', 'dmarc-reporting-body', 'spf-lookups-count',
    'dkim-body', 'bimi-body', 'reputation-body', 'reputation-status',
    'advanced-dns-body', 'awareness-body', 'awareness-badge', 'techstack-body', 'techstack-badge',
    'remediation-body', 'remediation-badge',
    'score-number', 'score-grade'
];

function buildDom() {
    let h = `<div id="score-card"><div class="score-card__title"></div><div id="score-ring-fill"></div><div id="score-findings"></div></div>`;
    h += CONTAINER_IDS.map(id => `<div id="${id}"></div>`).join('');
    // Modal de la KB, necesario para probar el flujo del botón "Añadir a BD".
    h += `<div id="add-kb-modal" class="hidden"><input id="kb-domain"><input id="kb-name"><select id="kb-category"><option value="marketing">Marketing</option></select></div>`;
    document.body.innerHTML = h;
}

// Construye un result realista con payloads XSS en datos derivados de DNS.
function maliciousResult() {
    const XSS = '<script>alert(1)</script>';
    const mxRecords = [{ priority: 10, host: `${XSS}.evil.com` }];
    const spfRaw = 'v=spf1 include:evil.com ~all';
    const dmarcRaw = 'v=DMARC1; p=reject; rua=mailto:a@b.com';
    const result = analyze(mxRecords, spfRaw, dmarcRaw, {
        domain: 'evil.com',
        txtVerifications: [{ name: XSS, category: 'seg', record: XSS, fullRecord: XSS }],
        nsRecords: [`${XSS}.ns.com`],
        mtaSts: null,
        tlsRpt: null,
        srvRecords: {},
        daneRecords: {}
    });
    result.spfLookups = 1;
    result.spfTree = { domain: XSS, lookups: 1, error: null, children: [] };
    result.dkimRecords = { records: [{ selector: XSS, record: XSS }], errors: [] };
    result.bimiRecord = null;
    result.rblResults = [{ host: `${XSS}.evil.com`, ip: '1.2.3.4', checks: [{ listed: false, rbl: 'bl.spamcop.net' }] }];
    result.awarenessResult = null;
    result.scoreCard = calculateScoreAndFindings(result);
    return result;
}

// Result con un SEG cuya única evidencia es un token TXT y un MX que NO lo confirma
// (caso Amazon): la detección debe marcarlo unconfirmed y la UI/export avisarlo.
function unconfirmedSegResult() {
    const mxRecords = [{ priority: 5, host: 'acme-smtp.acme.com' }];
    const spfRaw = 'v=spf1 include:amazonses.com -all';
    const dmarcRaw = 'v=DMARC1; p=quarantine; rua=mailto:a@b.com';
    const result = analyze(mxRecords, spfRaw, dmarcRaw, {
        domain: 'acme.com',
        txtVerifications: [{ name: 'Barracuda', category: 'seg', record: 'barracuda-domain-verification=abc', fullRecord: 'barracuda-domain-verification=abc' }],
        nsRecords: [],
        mtaSts: null,
        tlsRpt: null,
        srvRecords: {},
        daneRecords: {}
    });
    result.spfLookups = 1;
    result.spfTree = { domain: 'acme.com', lookups: 1, error: null, children: [] };
    result.dkimRecords = { records: [], errors: [] };
    result.bimiRecord = null;
    result.rblResults = [];
    result.awarenessResult = null;
    result.scoreCard = calculateScoreAndFindings(result);
    return result;
}

describe('renderResults (jsdom, integración)', () => {
    beforeEach(buildDom);

    it('avisa "sin confirmar en el MX" para un SEG solo-TXT (UI y export)', () => {
        const result = unconfirmedSegResult();
        const barracuda = result.segList.find(s => s.name === 'Barracuda');
        expect(barracuda.unconfirmed).toBe(true);
        expect(barracuda.level).toBe('baja');

        renderResults('acme.com', result);
        expect(document.getElementById('security-body').innerHTML).toContain('Sin confirmar en el MX');

        state.currentResult = result;
        state.currentDomain = 'acme.com';
        const report = generateReportHTML().toString();
        expect(report).toContain('Sin confirmar en el MX');
    });

    it('renderiza sin lanzar y escapa los payloads XSS', () => {
        expect(() => renderResults('evil.com', maliciousResult())).not.toThrow();
        const body = document.body.innerHTML;
        // El payload nunca debe aparecer como etiqueta script ejecutable
        expect(body).not.toContain('<script>alert(1)</script>');
        // Debe aparecer escapado en alguna parte
        expect(body).toContain('&lt;script&gt;');
        // No debe haber nodos <script> reales inyectados
        expect(document.querySelectorAll('script').length).toBe(0);
    });

    it('ICES de confianza baja (<50%) no se afirma como detectado', () => {
        const result = maliciousResult();
        result.segList = [];
        result.icesList = [{ name: 'Cisco Secure Email', level: 'baja', score: 0.35, evidence: [], source: 'cisco-ci-domain-verification' }];
        renderResults('acme.com', result);

        const secBody = document.getElementById('security-body').innerHTML;
        // No debe afirmar "ICES Detectado" para una confianza del 35%.
        expect(secBody).not.toContain('ICES Detectado');
        expect(secBody).toContain('sin evidencia concluyente');
        // El resumen marca la detección como "(posible)".
        expect(document.getElementById('summary-security-value').textContent).toContain('(posible)');
    });

    it('ICES de confianza alta (≥50%) sí se muestra como detectado', () => {
        const result = maliciousResult();
        result.segList = [];
        result.icesList = [{ name: 'Abnormal Security', level: 'alta', score: 0.85, evidence: [], source: 'mx' }];
        renderResults('acme.com', result);
        const secBody = document.getElementById('security-body').innerHTML;
        expect(secBody).toContain('ICES Detectado');
        expect(secBody).not.toContain('sin evidencia concluyente');
    });

    it('la tabla SPF no usa onclick inline y el payload con comillas llega intacto al modal (fix XSS)', () => {
        // encodeURIComponent no escapa comillas simples ni paréntesis: con el antiguo
        // onclick inline, este include ejecutaba alert(1) al pulsar "Añadir a BD".
        const PAYLOAD = "'-alert(1)-'.evil.com";
        const result = analyze(
            [{ priority: 10, host: 'mx.evil.com' }],
            `v=spf1 include:${PAYLOAD} ~all`,
            'v=DMARC1; p=reject; rua=mailto:a@b.com',
            { domain: 'evil.com', txtVerifications: [], nsRecords: [], mtaSts: null, tlsRpt: null, srvRecords: {}, daneRecords: {} }
        );
        result.spfLookups = 1;
        result.spfTree = { domain: 'evil.com', lookups: 1, error: null, children: [] };
        result.dkimRecords = { records: [], errors: [] };
        result.bimiRecord = null;
        result.rblResults = [];
        result.awarenessResult = null;
        result.scoreCard = calculateScoreAndFindings(result);

        renderResults('evil.com', result);
        const spfBody = document.getElementById('spf-table-body').innerHTML;
        expect(spfBody).not.toContain('onclick');

        const btn = document.querySelector('#spf-table-body button[data-kb-domain]');
        expect(btn).toBeTruthy();
        expect(btn.dataset.kbDomain).toBe(PAYLOAD);

        // El listener delegado abre el modal con el valor literal, sin evaluar JS.
        btn.click();
        expect(document.getElementById('kb-domain').value).toBe(PAYLOAD);
        expect(document.getElementById('add-kb-modal').classList.contains('hidden')).toBe(false);
    });

    it('muestra "No identificado" traducido cuando no hay proveedor', () => {
        const result = maliciousResult();
        renderResults('evil.com', result);
        const provVal = document.getElementById('summary-provider-value').textContent;
        expect(provVal.length).toBeGreaterThan(0);
    });

    it('generateReportHTML (export) corre y escapa los payloads', () => {
        state.currentResult = maliciousResult();
        state.currentDomain = 'evil.com';
        let report = '';
        expect(() => { report = generateReportHTML().toString(); }).not.toThrow();
        expect(report.length).toBeGreaterThan(100);
        expect(report).not.toContain('<script>alert(1)</script>');
        expect(report).toContain('&lt;script&gt;');
    });

    it('el informe incluye DNSSEC, DANE, SRV, árbol SPF y autorización DMARC externa', () => {
        const result = maliciousResult();
        result.dnssec = { signed: true, ad: true };
        result.daneRecords = { 'mx.evil.com': ['3 1 1 abcd'] };
        result.srvRecords = { submission: [{ target: 'smtp.evil.com', port: '587' }] };
        result.spfTree = { domain: 'evil.com', lookups: 2, error: null, children: [{ type: 'include', target: 'a.com', tree: { domain: 'a.com', lookups: 1, error: null, children: [] } }] };
        result.dmarcExternalAuth = [{ uri: 'mailto:r@ext.com', destDomain: 'ext.com', authorized: false }];
        state.currentResult = result;
        state.currentDomain = 'evil.com';
        const report = generateReportHTML().toString();
        // Secciones que antes faltaban en el informe:
        expect(report).toContain('DNSSEC');
        expect(report).toContain('DANE');
        expect(report).toContain('mx.evil.com');       // DANE por MX
        expect(report).toContain('smtp.evil.com');      // SRV
        expect(report).toContain('lookups');            // árbol SPF
        expect(report).toContain('ext.com');            // autorización DMARC externa
    });

    it('no deja títulos de sección del informe hardcodeados en inglés', () => {
        state.currentResult = maliciousResult();
        state.currentDomain = 'evil.com';
        const report = generateReportHTML().toString();
        expect(report).not.toContain('6. Advanced DNS');
        expect(report).not.toContain('>Name<');
        expect(report).not.toContain('DNS Lookups:');
    });
});

// ===========================================================================
// DMARC en la UI y en el informe: datos del registro auditado con marcado, t=y y
// política efectiva. Antes, p/sp/pct entraban crudos en el informe exportado.
// ===========================================================================
function dmarcResult(dmarcRaw, extra = {}) {
    const result = analyze([{ priority: 10, host: 'mx.acme.com' }], 'v=spf1 -all', dmarcRaw, {
        domain: 'acme.com', mtaSts: null, tlsRpt: null, srvRecords: {}, daneRecords: {}, ...extra
    });
    Object.assign(result, {
        spfLookups: 1,
        spfTree: { domain: 'acme.com', lookups: 1, error: null, children: [] },
        dkimRecords: { records: [], errors: [] },
        bimiRecord: null,
        rblResults: [],
        awarenessResult: null
    });
    result.scoreCard = calculateScoreAndFindings(result);
    return result;
}

describe('DMARC con marcado en las etiquetas (UI e informe)', () => {
    beforeEach(buildDom);

    const EVIL = 'v=DMARC1; p=<img data-evil=1 src=https://evil.example/p.gif>; sp=<b data-evil=1>sp</b>; np=<i data-evil=1>np</i>; t=<u data-evil=1>t</u>; psd=<s data-evil=1>psd</s>; pct=<em data-evil=1>9</em>; rua=mailto:a@acme.com';

    it('el informe exportado no inyecta ningún elemento del registro', () => {
        state.currentResult = dmarcResult(EVIL);
        state.currentDomain = 'acme.com';
        const container = document.createElement('div');
        container.innerHTML = generateReportHTML().toString();
        expect(container.querySelectorAll('[data-evil]').length).toBe(0);
        expect(container.querySelectorAll('img').length).toBe(0);
        expect(container.textContent).toContain('data-evil');
    });

    it('la interfaz tampoco', () => {
        renderResults('acme.com', dmarcResult(EVIL));
        expect(document.querySelectorAll('[data-evil]').length).toBe(0);
    });
});

describe('DMARC: la interfaz y el informe dicen la política que se aplica', () => {
    beforeEach(buildDom);

    it('p=reject; t=y se resume como quarantine en modo prueba', () => {
        const result = dmarcResult('v=DMARC1; p=reject; t=y; rua=mailto:a@acme.com');
        renderResults('acme.com', result);
        const summary = document.getElementById('summary-dmarc-value');
        expect(summary.textContent).toContain('Quarantine');
        expect(summary.textContent).toContain('REJECT');
        expect(summary.classList.contains('dmarc-policy--quarantine')).toBe(true);
        const body = document.getElementById('dmarc-body').textContent;
        expect(body).toContain('Modo prueba (t)');
        expect(body).toContain('Receptores RFC 9989: QUARANTINE');

        state.currentResult = result;
        state.currentDomain = 'acme.com';
        const report = generateReportHTML().toString();
        expect(report).toContain('REJECT en modo prueba');
    });

    it('un subdominio que hereda muestra de dónde y con qué etiqueta', () => {
        const result = dmarcResult('v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@acme.com', {
            domain: 'shop.acme.com', dmarcInherited: true, dmarcInheritedFrom: 'acme.com',
            dmarcSource: 'org', dmarcPolicyDomain: 'acme.com', dmarcOrgDomain: 'acme.com'
        });
        renderResults('shop.acme.com', result);
        const body = document.getElementById('dmarc-body').textContent;
        expect(body).toContain('Heredada de acme.com (etiqueta sp)');
        expect(body).toContain('Dominio organizativo (Tree Walk, RFC 9989)');
        expect(document.getElementById('summary-dmarc-value').textContent).toContain('heredada de acme.com');
    });

    it('marca como no válido un rua sin mailto:', () => {
        renderResults('acme.com', dmarcResult('v=DMARC1; p=reject; rua=dmarc@acme.com'));
        expect(document.getElementById('dmarc-reporting-body').textContent).toContain('No válido');
    });
});

describe('desglose: el tope de la nota se explica', () => {
    beforeEach(buildDom);

    it('una nota topada en 94 dice por qué junto a la suma sin topes', () => {
        // Sin MX solo cuenta la suplantación: quarantine suma 95 y el A+ exige reject.
        const result = analyze([], 'v=spf1 -all', 'v=DMARC1; p=quarantine; rua=mailto:a@b.com', {
            domain: 'acme.com', mtaSts: null, tlsRpt: null, srvRecords: {}, daneRecords: {}
        });
        Object.assign(result, {
            spfLookups: 1,
            spfTree: { domain: 'acme.com', lookups: 1, error: null, children: [] },
            dkimRecords: { records: [], errors: [] },
            bimiRecord: null, rblResults: [], awarenessResult: null
        });
        result.scoreCard = calculateScoreAndFindings(result);
        expect(result.scoreCard.cap).toEqual({ key: 'unverified', value: 94 });
        document.body.insertAdjacentHTML('beforeend', '<span id="score-number"></span><div id="score-breakdown-body"></div>');
        renderResults('acme.com', result);
        const note = document.querySelector('#score-breakdown-body .score-cat__cap');
        expect(note).not.toBeNull();
        expect(note.textContent).toContain('94');
        expect(note.textContent).not.toContain('{cap}');
        expect(document.getElementById('score-number').textContent).toBe('94');
    });
});

describe('v5: pastilla y hallazgo de filtrado entrante', () => {
    beforeEach(buildDom);

    const withMx = (...hosts) => {
        const result = analyze(hosts.map((host, i) => ({ priority: 10 + i, host })), 'v=spf1 -all', 'v=DMARC1; p=reject; rua=mailto:a@acme.com', {
            domain: 'acme.com', mtaSts: null, tlsRpt: null, srvRecords: {}, daneRecords: {}
        });
        Object.assign(result, {
            spfLookups: 1,
            spfTree: { domain: 'acme.com', lookups: 1, error: null, children: [] },
            dkimRecords: { records: [], errors: [] },
            bimiRecord: null, rblResults: [], awarenessResult: null
        });
        result.scoreCard = calculateScoreAndFindings(result);
        return result;
    };
    const chips = () => [...document.querySelectorAll('.score-card__title .score-card__chip')];

    it('con Proofpoint en el MX: pastilla verde con el vendor y hallazgo en la tarjeta', () => {
        renderResults('acme.com', withMx('mxa-1.gslb.pphosted.com'));
        expect(chips()).toHaveLength(3);
        const chip = chips()[1];
        expect(chip.textContent).toBe('Filtrado: Reforzado · Proofpoint');
        expect(chip.classList.contains('tag--safe')).toBe(true);
        expect(document.getElementById('score-findings').textContent)
            .toContain('Capa extra de seguridad detectada: Proofpoint');
    });

    it('con el MX directo a Microsoft 365: pastilla ámbar "Solo nativo"', () => {
        renderResults('acme.com', withMx('acme-com.mail.protection.outlook.com'));
        const chip = chips()[1];
        expect(chip.textContent).toBe('Filtrado: Solo nativo · Microsoft 365');
        expect(chip.classList.contains('tag--warning')).toBe(true);
    });

    it('el informe exportado lleva la línea de filtrado entrante', () => {
        state.currentResult = withMx('mxa-1.gslb.pphosted.com');
        state.currentDomain = 'acme.com';
        const container = document.createElement('div');
        container.innerHTML = generateReportHTML().toString();
        const text = container.textContent;
        expect(text).toContain('Filtrado entrante: Reforzado · Proofpoint (100/100)');
        expect(text).toContain('Capa extra de seguridad detectada: Proofpoint');
    });

    it('el desglose enseña el peso de cada eje', () => {
        document.body.insertAdjacentHTML('beforeend', '<div id="score-breakdown-body"></div>');
        renderResults('acme.com', withMx('mxa-1.gslb.pphosted.com'));
        const shares = [...document.querySelectorAll('#score-breakdown-body .score-cat__share')].map(e => e.textContent);
        expect(shares).toEqual(['60 % de la nota', '25 % de la nota', '15 % de la nota']);
    });
});

describe('BIMI: el logo no se pide al dominio auditado sin permiso', () => {
    beforeEach(buildDom);

    const bimiResult = () => {
        const result = dmarcResult('v=DMARC1; p=reject; rua=mailto:a@acme.com');
        result.bimiRecord = { record: 'v=BIMI1; l=https://acme.com/logo.svg', logo: 'https://acme.com/logo.svg', vmc: null, declined: false };
        return result;
    };

    it('por defecto carga el logo, sin Referer', () => {
        renderResults('acme.com', bimiResult());
        const bimi = document.getElementById('bimi-body');
        const img = bimi.querySelector('img.bimi-logo');
        expect(img).not.toBeNull();
        expect(img.referrerPolicy).toBe('no-referrer');
        expect(bimi.querySelector('.bimi-logo-load')).toBeNull();
    });

    it('con loadBimiLogos apagado ofrece un botón en vez de cargar la imagen', () => {
        saveSettings({ loadBimiLogos: false });
        try {
            renderResults('acme.com', bimiResult());
            const bimi = document.getElementById('bimi-body');
            expect(bimi.querySelector('img.bimi-logo')).toBeNull();
            const btn = bimi.querySelector('.bimi-logo-load');
            expect(btn).not.toBeNull();
            btn.click();
            const img = bimi.querySelector('img.bimi-logo');
            expect(img).not.toBeNull();
            expect(img.referrerPolicy).toBe('no-referrer');
        } finally {
            saveSettings({ loadBimiLogos: DEFAULT_SETTINGS.loadBimiLogos });
        }
    });
});

// ===========================================================================
// v5.2: anexo de registros de corrección, subdominios con correo, comparación con la
// muestra y tenant de Microsoft Entra, en la interfaz y en el informe.
// ===========================================================================
describe('v5.2 en el informe exportado', () => {
    beforeEach(buildDom);

    it('el anexo propone la escalera DMARC y escapa lo que viene del DNS (con Plan de remediación activado)', () => {
        saveSettings({ ...DEFAULT_SETTINGS, showRemediationPlan: true });
        try {
            const result = dmarcResult('v=DMARC1; p=none; rua=mailto:a@acme.com');
            result.dmarcExternalAuth = [{ uri: 'mailto:x@<b>vendor</b>.com', destDomain: '<b data-evil=1>vendor</b>.com', authorized: false }];
            state.currentResult = result;
            state.currentDomain = 'acme.com';
            const container = document.createElement('div');
            container.innerHTML = generateReportHTML().toString();
            const text = container.textContent;
            expect(text).toContain('Anexo: registros de corrección');
            expect(text).toContain('v=DMARC1; p=quarantine; rua=mailto:a@acme.com');
            expect(text).toContain('v=DMARC1; p=reject; rua=mailto:a@acme.com');
            expect(text).toContain('_dmarc.acme.com');
            expect(container.querySelectorAll('[data-evil]').length).toBe(0);
        } finally {
            saveSettings({ ...DEFAULT_SETTINGS });
        }
    });

    it('sin nada que corregir, el anexo lo dice (con Plan de remediación activado)', () => {
        saveSettings({ ...DEFAULT_SETTINGS, showRemediationPlan: true });
        try {
            const result = dmarcResult('v=DMARC1; p=reject; rua=mailto:a@acme.com', {
                mtaSts: { record: 'v=STSv1; id=1', policy: { validationReason: 'not_fetched' } },
                tlsRpt: { record: 'v=TLSRPTv1; rua=mailto:t@acme.com', rua: ['mailto:t@acme.com'] }
            });
            state.currentResult = result;
            state.currentDomain = 'acme.com';
            expect(generateReportHTML().toString()).toContain('No hace falta cambiar ninguno de los registros evaluados');
        } finally {
            saveSettings({ ...DEFAULT_SETTINGS });
        }
    });

    it('incluye la comparación con la muestra, los subdominios con correo y el tenant', () => {
        const result = dmarcResult('v=DMARC1; p=reject; rua=mailto:a@acme.com');
        result.mailSubdomains = {
            ctNames: 12, checked: 3, unresolved: 0,
            found: [{ name: 'news.acme.com', sends: true, receives: false, policy: 'none', inherited: true, spoofable: true }]
        };
        result.mailHosting = { ...result.mailHosting, entraTenant: { id: '9744600e-3e04-492e-baa1-25ec245c6f10', region: 'EU' } };
        state.currentResult = result;
        state.currentDomain = 'acme.com';
        const report = generateReportHTML().toString();
        expect(report).toContain('Comparación con la muestra');
        expect(report).toContain('grandes empresas');
        expect(report).toContain('news.acme.com');
        expect(report).toContain('Subdominios con correo suplantables');
        expect(report).toContain('9744600e-3e04-492e-baa1-25ec245c6f10 · región Europa');
    });
});

describe('v5.2 en la interfaz', () => {
    beforeEach(() => {
        buildDom();
        document.body.insertAdjacentHTML('beforeend', '<p id="score-benchmark"></p><span id="mailsub-badge"></span><div id="mailsub-body"></div>');
    });

    it('la tarjeta de nota dice dónde queda la letra frente a la muestra', () => {
        renderResults('acme.com', dmarcResult('v=DMARC1; p=reject; rua=mailto:a@acme.com'));
        expect(document.getElementById('score-benchmark').textContent).toMatch(/muestra de 61 grandes empresas/);
    });

    it('el panel de subdominios: buscando, fallo, sin nombres CT y resultados escapados', async () => {
        const { renderMailSubdomains } = await import('./ui.js');
        renderMailSubdomains(undefined);
        expect(document.getElementById('mailsub-body').textContent).toContain('Buscando subdominios');
        renderMailSubdomains(null);
        expect(document.getElementById('mailsub-body').textContent).toContain('No se pudieron comprobar');
        renderMailSubdomains({ ctNames: 0, checked: 0, found: [], unresolved: 0 });
        expect(document.getElementById('mailsub-body').textContent).toContain('no devolvieron nombres');
        // Sin nombres no se comprobó nada: la insignia no dice "sin suplantables".
        expect(document.getElementById('mailsub-badge').textContent).toBe('—');
        renderMailSubdomains({
            ctNames: 20, checked: 2, unresolved: 1,
            found: [
                { name: '<img src=x onerror=alert(1)>.acme.com', sends: true, receives: true, policy: 'none', inherited: true, spoofable: true },
                { name: 'mail.acme.com', sends: false, receives: true, policy: 'reject', inherited: false, spoofable: false },
                { name: 'raro.acme.com', sends: true, receives: false, policy: 'unknown', inherited: false, spoofable: null }
            ]
        });
        const body = document.getElementById('mailsub-body');
        expect(body.querySelector('img')).toBeNull();
        expect(body.textContent).toContain('De 20 nombres vistos en certificados públicos se han consultado 2');
        expect(body.textContent).toContain('1 no se pudo consultar');
        const status = [...body.querySelectorAll('tbody tr td:last-child')].map(td => td.textContent.trim());
        expect(status).toEqual(['Suplantable', 'Protegido', 'Sin comprobar']);
        expect(document.getElementById('mailsub-badge').textContent).toBe('1 suplantable');
    });

    it('el panel de hospedaje muestra el tenant de Entra', () => {
        const result = dmarcResult('v=DMARC1; p=reject; rua=mailto:a@acme.com');
        result.mailHosting = { ...result.mailHosting, entraTenant: { id: 'abc-tenant', region: 'XX' } };
        renderResults('acme.com', result);
        // Región desconocida: se muestra el código tal cual.
        expect(document.getElementById('provider-body').textContent).toContain('Tenant de Microsoft Entra: abc-tenant · región XX');
    });
});

// ===========================================================================
// Filtro de entrada con un gateway en el MX y el proveedor deducido del SPF (caso
// salesforce.com: MX en Proofpoint, `include:_spf.google.com`). El SPF dice quién envía;
// quién filtra la entrada lo dice el MX.
// ===========================================================================
describe('filtro de entrada: el gateway del MX manda sobre el proveedor del SPF', () => {
    beforeEach(buildDom);

    const mxSpfResult = (hosts, spfRaw, domain = 'salesforce.com') => {
        const result = analyze(hosts.map((host, i) => ({ priority: 10 + i, host })), spfRaw, `v=DMARC1; p=reject; rua=mailto:a@${domain}`, {
            domain, mtaSts: null, tlsRpt: null, srvRecords: {}, daneRecords: {}
        });
        Object.assign(result, {
            spfLookups: 1,
            spfTree: { domain, lookups: 1, error: null, children: [] },
            dkimRecords: { records: [], errors: [] },
            bimiRecord: null, rblResults: [], awarenessResult: null
        });
        result.scoreCard = calculateScoreAndFindings(result);
        return result;
    };
    const salesforce = () => mxSpfResult(
        ['mxa-00177002.gslb.pphosted.com', 'mxb-00177002.gslb.pphosted.com'],
        'v=spf1 include:_spf.google.com -all'
    );
    const chipText = () => document.querySelectorAll('.score-card__title .score-card__chip')[1].textContent;
    // El primer bloque del panel es el del filtro de entrada.
    const inboundBlock = () => {
        const block = document.querySelector('#provider-body .info-block');
        return {
            label: block.querySelector('.info-block__label').textContent,
            value: block.querySelector('.info-block__value').textContent,
            detail: block.querySelector('.info-block__detail').textContent
        };
    };

    it('el panel dice Proofpoint y que lo dice el MX', () => {
        renderResults('salesforce.com', salesforce());
        expect(inboundBlock()).toEqual({
            label: 'Filtro de entrada (MX)',
            value: 'Proofpoint',
            detail: 'MX apunta a mxa-00177002.gslb.pphosted.com'
        });
        expect(document.getElementById('provider-body').textContent).not.toContain('_spf.google.com');
    });

    it('el informe dice Proofpoint en el bloque de hospedaje', () => {
        state.currentResult = salesforce();
        state.currentDomain = 'salesforce.com';
        const container = document.createElement('div');
        container.innerHTML = generateReportHTML().toString();
        const text = container.textContent;
        expect(text).toContain('Filtro de entrada (MX): Proofpoint');
        expect(text).not.toContain('Filtro de entrada (MX): Google Workspace');
        // El resumen ejecutivo ya separaba los dos ejes: el filtrado sale de la nota y el
        // proveedor lleva su fuente, así que no afirma que Google filtre la entrada.
        expect(text).toContain('Filtrado entrante: Reforzado · Proofpoint');
        expect(text).toMatch(/Proveedor de Correo: Google Workspace\s*\(SPF include: _spf\.google\.com\)/);
    });

    it('el resumen sigue nombrando al proveedor y pone Proofpoint como capa de seguridad', () => {
        renderResults('salesforce.com', salesforce());
        // La tarjeta pregunta por el proveedor, no por quién filtra la entrada.
        expect(document.getElementById('summary-provider-value').textContent).toBe('Google Workspace');
        expect(document.getElementById('summary-security-value').textContent).toBe('Proofpoint');
        // Y la nota no cambia.
        expect(chipText()).toBe('Filtrado: Reforzado · Proofpoint');
    });

    it('con el gateway al lado de un MX directo al proveedor, el filtro sigue siendo el gateway', () => {
        renderResults('acme.com', mxSpfResult(['mxa-1.gslb.pphosted.com', 'acme-com.mail.protection.outlook.com'], 'v=spf1 -all', 'acme.com'));
        expect(inboundBlock().value).toBe('Proofpoint');
        expect(inboundBlock().detail).toBe('MX apunta a mxa-1.gslb.pphosted.com');
    });

    it('un ICES en modo inline en el MX también es el filtro de entrada', () => {
        renderResults('acme.com', mxSpfResult(['acme-com.mailprotection.checkpoint.com'], 'v=spf1 include:spf.protection.outlook.com -all', 'acme.com'));
        expect(inboundBlock().value).toBe('Avanan (Check Point Harmony Email)');
        expect(inboundBlock().detail).toBe('MX apunta a acme-com.mailprotection.checkpoint.com');
    });

    it('con el MX en el propio dominio, el filtro es un servidor propio aunque el SPF nombre a Microsoft', () => {
        renderResults('acme.com', mxSpfResult(['mail.acme.com'], 'v=spf1 include:spf.protection.outlook.com -all', 'acme.com'));
        expect(inboundBlock().value).toBe('Servidor propio');
        expect(inboundBlock().detail).toBe('MX apunta a mail.acme.com');
        // El proveedor sigue donde corresponde: en la tarjeta del resumen.
        expect(document.getElementById('summary-provider-value').textContent).toBe('Microsoft 365');
    });

    it('con un MX de un tercero que no se reconoce, no identificado y el MX de menor prioridad', () => {
        renderResults('acme.com', mxSpfResult(['mx1.raro.net', 'mx2.raro.net'], 'v=spf1 include:_spf.google.com -all', 'acme.com'));
        expect(inboundBlock().value).toBe('No identificado');
        expect(inboundBlock().detail).toBe('MX apunta a mx1.raro.net');
    });

    it('sin MX, no aplica', () => {
        renderResults('acme.com', mxSpfResult([], 'v=spf1 include:_spf.google.com -all', 'acme.com'));
        expect(inboundBlock().value).toBe('No aplica');
        expect(inboundBlock().detail).toBe('No se encontraron registros MX');
    });

    it('sin gateway en el MX, el filtro de entrada es el proveedor del MX', () => {
        renderResults('acme.com', mxSpfResult(['acme-com.mail.protection.outlook.com'], 'v=spf1 include:_spf.google.com -all', 'acme.com'));
        expect(inboundBlock().value).toBe('Microsoft 365');
        expect(inboundBlock().detail).toBe('MX apunta a acme-com.mail.protection.outlook.com');
    });
});

describe('v5.3: DKIM/DANE, árbol SPF void/macro/coste, MX IP/ASN, subdominios takeover y export Markdown', () => {
    beforeEach(buildDom);

    it('renderiza detalles DKIM (algoritmo, bits, CNAME), DANE decodificado, void/macro SPF y MX con IP/ASN', () => {
        const result = analyze(
            [{ priority: 10, host: 'mx1.acme.com' }],
            'v=spf1 include:_spf.google.com a:dead.acme.com exists:%{i}.spf.acme.com -all',
            'v=DMARC1; p=reject; rua=mailto:dmarc@acme.com',
            {
                domain: 'acme.com',
                daneRecords: {
                    'mx1.acme.com': ['3 1 1 2BB183AF5F22'],
                    validated: { 'mx1.acme.com': true }
                },
                dnssec: { signed: true, hasDnskey: true, ad: true, validationKnown: true }
            }
        );
        result.spfLookups = 5;
        result.spfTree = {
            domain: 'acme.com',
            record: 'v=spf1 include:_spf.google.com a:dead.acme.com exists:%{i}.spf.acme.com -all',
            lookups: 5,
            error: null,
            children: [
                { type: 'include', target: '_spf.google.com', tree: { domain: '_spf.google.com', record: 'v=spf1 include:_netblocks.google.com ~all', lookups: 2, error: null, children: [] } },
                { type: 'a', target: 'dead.acme.com', void: true },
                { type: 'exists', target: '%{i}.spf.acme.com', macro: true }
            ]
        };
        result.dkimRecords = {
            records: [{ selector: 's1', record: 'v=DKIM1; k=ed25519; p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', cname: 's1.domainkey.sendgrid.net' }],
            errors: []
        };
        result.mxDetails = {
            'mx1.acme.com': { ips: ['198.51.100.10'], cname: 'cname-target.acme.com', unresolved: false, hasPrivateIp: false }
        };
        result.ipIntel = {
            '198.51.100.10': { ip: '198.51.100.10', asn: '64500', asName: 'ACME-NET', country: 'ES' }
        };
        result.scoreCard = calculateScoreAndFindings(result);
        renderResults('acme.com', result);

        expect(document.getElementById('mx-body').textContent).toContain('198.51.100.10 · AS64500 ACME-NET (ES)');
        expect(document.getElementById('mx-body').textContent).toContain('CNAME → cname-target.acme.com');
        expect(document.getElementById('dkim-body').textContent).toContain('Ed25519');
        expect(document.getElementById('dkim-body').textContent).toContain('s1.domainkey.sendgrid.net');
        expect(document.getElementById('advanced-dns-body').textContent).toContain('DANE-EE · SPKI · SHA-256');
        expect(document.getElementById('advanced-dns-body').textContent).toContain('DNSSEC validado');
        expect(document.getElementById('spf-tree-body').textContent).toContain('+3');
        expect(document.getElementById('spf-tree-body').textContent).toContain('Void');
        expect(document.getElementById('spf-tree-body').textContent).toContain('Macro');
        expect(document.querySelector('[data-scroll-panel]')).not.toBeNull();

        state.currentDomain = 'acme.com';
        state.currentResult = result;
        const md = generateReportMarkdown();
        expect(md).toContain('# ');
        expect(md).toContain('Ed25519');
        expect(md).toContain('DANE-EE · SPKI · SHA-256');
        expect(md).toContain('198.51.100.10');
        expect(md).toContain('+3 lookups');
        expect(md).toContain('[Void]');
    });

    it('renderMailSubdomains muestra detalles SPF, takeover colgante y botón de auditoría manteniendo td:last-child', () => {
        document.body.insertAdjacentHTML('beforeend', '<span id="mailsub-badge"></span><div id="mailsub-body"></div>');
        renderMailSubdomains({
            ctNames: 5,
            checked: 2,
            unresolved: 0,
            found: [
                {
                    name: 'shop.acme.com',
                    sends: true,
                    receives: false,
                    policy: 'reject',
                    inherited: false,
                    spoofable: false,
                    spfServices: ['SendGrid'],
                    spfQualifier: '~all',
                    cname: 'acme.myshopify.com',
                    danglingCname: true,
                    takeoverProvider: 'Shopify'
                }
            ]
        });
        const body = document.getElementById('mailsub-body');
        expect(body.textContent).toContain('SPF: SendGrid · ~all');
        expect(body.textContent).toContain('CNAME → acme.myshopify.com (Shopify)');
        expect(body.querySelector('tbody tr td:last-child').textContent).toContain('Takeover: Shopify');
        expect(body.querySelector('[data-audit-domain="shop.acme.com"]')).not.toBeNull();
        expect(document.getElementById('mailsub-badge').textContent).toContain('1 takeover');
    });

    it('el panel MX ofrece clasificar un MX externo desconocido y agrupa IPs que comparten ASN', () => {
        document.getElementById('kb-category').insertAdjacentHTML('beforeend', '<option value="seg">SEG</option>');
        const result = analyze(
            [{ priority: 10, host: 'mx1.desconocido.net' }],
            'v=spf1 -all',
            'v=DMARC1; p=reject; rua=mailto:a@acme.es',
            { domain: 'acme.es' }
        );
        result.spfLookups = 0;
        result.mxDetails = {
            'mx1.desconocido.net': {
                ips: ['130.117.89.21', '130.117.89.5', '130.117.89.6'],
                cname: null,
                unresolved: false,
                hasPrivateIp: false
            }
        };
        result.ipIntel = {
            '130.117.89.21': { ip: '130.117.89.21', asn: '174', asName: 'COGENT-174', country: 'US' },
            '130.117.89.5': { ip: '130.117.89.5', asn: '174', asName: 'COGENT-174', country: 'US' }
        };
        result.scoreCard = calculateScoreAndFindings(result);
        renderResults('acme.es', result);

        const mxBody = document.getElementById('mx-body');
        const btn = mxBody.querySelector('button.mx-kb-btn[data-kb-domain="desconocido.net"][data-kb-list="mx"]');
        expect(btn).toBeTruthy();
        btn.click();
        expect(document.getElementById('add-kb-modal').classList.contains('hidden')).toBe(false);
        expect(document.getElementById('add-kb-modal').dataset.kbList).toBe('mx');
        expect(document.getElementById('kb-domain').value).toBe('desconocido.net');

        expect(mxBody.querySelectorAll('.mx-asn-group')).toHaveLength(1);
        expect(mxBody.querySelector('.mx-asn-chip').textContent).toBe('AS174 COGENT-174 (US)');
        // El nombre del ASN aparece una sola vez para las dos IPs agrupadas.
        expect(mxBody.textContent.match(/AS174 COGENT-174/g)).toHaveLength(1);
        expect(mxBody.textContent).toContain('130.117.89.6');
    });

    it('usa el campo cc de getIpIntel, exporta RBL listadas en Markdown y enlaza todos los hallazgos a su panel', () => {
        const result = analyze(
            [{ priority: 10, host: 'mx1.acme.es' }],
            'v=spf1 include:_spf.google.com -all',
            'v=DMARC1; p=reject; rua=mailto:dmarc@acme.es',
            { domain: 'acme.es' }
        );
        result.spfLookups = 1;
        result.mxDetails = {
            'mx1.acme.es': { ips: ['198.51.100.25'], cname: null, unresolved: false, hasPrivateIp: false }
        };
        // Forma real devuelta por getIpIntel() en api.js (`cc`, sin `country`).
        result.ipIntel = {
            '198.51.100.25': { ip: '198.51.100.25', asn: '64512', asName: 'ACME-ES', cc: 'ES' }
        };
        result.rblResults = [
            {
                host: 'mx1.acme.es',
                ip: '198.51.100.25',
                checks: [
                    { rbl: 'Spamhaus ZEN', status: 'listed', listed: true },
                    { rbl: 'Spamcop', status: 'clean', listed: false }
                ]
            }
        ];
        result.scoreCard = calculateScoreAndFindings(result);
        renderResults('acme.es', result);

        expect(document.getElementById('mx-body').textContent).toContain('198.51.100.25 · AS64512 ACME-ES (ES)');

        state.currentDomain = 'acme.es';
        state.currentResult = result;
        const md = generateReportMarkdown();
        expect(md).toContain('198.51.100.25 (AS64512 ACME-ES (ES))');
        expect(md).toContain('- **Reputación en Listas Negras (RBL):** ⚠ Listado en 1 lista(s)');

        expect(findingTargetPanel('finding_filter_seg')).toBe('panel-security');
        expect(findingTargetPanel('finding_filter_bypass')).toBe('panel-security');
        expect(findingTargetPanel('finding_tls_rpt_ok')).toBe('panel-advanced-dns');
        expect(findingTargetPanel('finding_tls_rpt_rua_invalid')).toBe('panel-advanced-dns');
        expect(findingTargetPanel('finding_transport_not_applicable')).toBe('panel-advanced-dns');
        expect(findingTargetPanel('finding_sender_surface')).toBe('panel-spf');
        expect(findingTargetPanel('finding_sender_surface_with_ips')).toBe('panel-spf');
        expect(findingTargetPanel('finding_dns_zone_servfail')).toBe('panel-dkim');
        expect(findingTargetPanel('finding_dmarc_reporting_ok')).toBe('panel-dmarc-reporting');
        expect(findingTargetPanel('finding_dmarc_ruf_only')).toBe('panel-dmarc-reporting');
        expect(findingTargetPanel('finding_dmarc_policy_reject')).toBe('panel-dmarc');
        expect(findingTargetPanel('finding_enforcement_ready')).toBe('panel-dmarc');
    });

    it('renderiza TTLs, panel en vivo de remediación, paridad completa de Markdown y exportación JSON', () => {
        expect(formatTtl(45)).toBe('45s');
        expect(formatTtl(300)).toBe('5m');
        expect(formatTtl(3600)).toBe('1h');
        expect(formatTtl(90000)).toBe('1d 1h');
        expect(formatTtl(null)).toBeNull();

        const result = analyze(
            [{ priority: 10, host: 'mx1.acme.es', ttl: 300 }],
            'v=spf1 include:_spf.google.com ptr -all',
            'v=DMARC1; p=none; rua=mailto:dmarc@externo.org',
            {
                domain: 'acme.es',
                spfData: { record: 'v=spf1 include:_spf.google.com ptr -all', records: ['v=spf1 include:_spf.google.com ptr -all'], multiple: false, ttl: 600 },
                dmarcData: { record: 'v=DMARC1; p=none; rua=mailto:dmarc@externo.org', records: ['v=DMARC1; p=none; rua=mailto:dmarc@externo.org'], multiple: false, ttl: 3600 },
                nsRecords: ['ns1.cloudflare.com'],
                nsProvider: { name: 'Cloudflare DNS', hint: 'Proxy/DNS' },
                txtVerifications: [{ name: 'Google', category: 'other', record: 'google-site-verification=abc' }],
                srvRecords: { autodiscover: [{ priority: '0', weight: '0', port: '443', target: 'autodiscover.outlook.com' }] }
            }
        );
        result.spfLookups = 2;
        result.dkimRecords = { records: [{ selector: 'google', record: 'v=DKIM1; k=ed25519; p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', ttl: 1800 }], errors: [] };
        result.bimiRecord = { record: 'v=BIMI1; l=https://acme.es/logo.svg', logo: 'https://acme.es/logo.svg', vmc: null, ttl: 86400 };
        result.dmarcExternalAuth = [{ uri: 'mailto:dmarc@externo.org', destDomain: 'externo.org', authorized: false }];
        result.scoreCard = calculateScoreAndFindings(result);
        renderResults('acme.es', result);

        expect(document.getElementById('mx-body').textContent).toContain('TTL 5m');
        expect(document.getElementById('dkim-body').textContent).toContain('TTL 30m');
        expect(document.getElementById('bimi-body').textContent).toContain('TTL 1d');
        expect(document.getElementById('remediation-body').textContent).toContain('_dmarc.acme.es');
        expect(document.getElementById('remediation-body').querySelector('[data-copy-remediation]')).not.toBeNull();
        expect(document.querySelectorAll('#score-findings [data-finding-filter]')).toHaveLength(3);

        state.currentDomain = 'acme.es';
        state.currentResult = result;
        // Por defecto, el anexo de remediación queda fuera de los informes (showRemediationPlan: false).
        saveSettings({ ...DEFAULT_SETTINGS, showRemediationPlan: false });
        const mdOff = generateReportMarkdown();
        expect(mdOff).toContain('TTL 5m');
        expect(mdOff).toContain('TTL 10m');
        expect(mdOff).toContain('TTL 1h');
        expect(mdOff).toContain('Cloudflare DNS');
        expect(mdOff).toContain('google-site-verification=abc');
        expect(mdOff).toContain('autodiscover.outlook.com:443');
        expect(mdOff).toContain('externo.org');
        expect(mdOff).not.toContain('Anexo: registros de corrección');
        expect(generateReportHTML()).not.toContain('Anexo: registros de corrección');
        const parsedOff = JSON.parse(generateReportJSON());
        expect(parsedOff.remediations).toBeUndefined();
        expect(parsedOff.techStack).toBeDefined();

        // Al activar showRemediationPlan en Ajustes, todos los formatos incluyen el anexo.
        saveSettings({ ...DEFAULT_SETTINGS, showRemediationPlan: true });
        try {
            expect(generateReportMarkdown()).toContain('Anexo: registros de corrección');
            expect(generateReportHTML()).toContain('Anexo: registros de corrección');
            const parsed = JSON.parse(generateReportJSON());
            expect(parsed).toMatchObject({
                schemaVersion: '1.0',
                domain: 'acme.es',
                scoreCard: { score: result.scoreCard.score }
            });
            expect(Array.isArray(parsed.remediations)).toBe(true);
            expect(parsed.remediations.length).toBeGreaterThan(0);
        } finally {
            saveSettings({ ...DEFAULT_SETTINGS });
        }
    });

    it('pinta RDAP en cabecera, FIPS y verificación en MX, herramienta DMARC en resumen y Tech Stack en UI e informes', () => {
        const result = analyze(
            [
                { priority: 10, host: 'aspmx.l.google.com', ttl: 3600 },
                { priority: 20, host: '4tpefj55u76c.fips.mail-manager-smtp.us-east-1.on.aws', ttl: 3600 },
                { priority: 32767, host: 'ms24241164.msv1.invalid', ttl: 3600 }
            ],
            'v=spf1 include:_spf.google.com -all',
            'v=DMARC1; p=reject; rua=mailto:d@dmarc.valimail.com',
            {
                domain: 'mail.sonatype.com',
                dmarcOrgDomain: 'sonatype.com',
                txtVerifications: [{ name: 'Okta', category: 'other', stack: 'identity_security', record: 'okta-verification=abc' }],
                nsProvider: { name: 'Cloudflare', hint: null, ns: 'ns1.cloudflare.com' }
            }
        );
        result.domainRdap = {
            domain: 'sonatype.com',
            registered: '2008-03-10T00:00:00Z',
            expires: '2029-03-10T00:00:00Z',
            ageDays: 6865,
            ageYears: 18,
            registrar: 'MarkMonitor Inc.',
            corporateRegistrar: true,
            locked: true
        };
        result.spfLookups = 1;
        result.scoreCard = calculateScoreAndFindings(result);
        renderResults('mail.sonatype.com', result);

        const meta = document.getElementById('result-domain-meta');
        expect(meta.hidden).toBe(false);
        expect(meta.textContent).toContain('MarkMonitor Inc.');
        expect(meta.textContent).toContain('Corporativo');
        expect(meta.textContent).toContain('2008');
        expect(meta.textContent).toContain('sonatype.com');

        const dmarcTool = document.getElementById('summary-dmarc-tool');
        expect(dmarcTool.hidden).toBe(false);
        expect(dmarcTool.textContent).toContain('Valimail');

        const mxBody = document.getElementById('mx-body');
        expect(mxBody.textContent).toContain('Amazon SES Mail Manager');
        expect(mxBody.textContent).toContain('FIPS');
        expect(mxBody.textContent).toContain('Microsoft 365 · Verificación DNS');
        expect(mxBody.querySelector('.mx-kb-btn')).toBeNull();
        expect(document.getElementById('security-body').textContent).not.toContain('msv1.invalid');

        const stackBody = document.getElementById('techstack-body');
        expect(stackBody.textContent).toContain('Valimail');
        expect(stackBody.textContent).toContain('Okta');
        expect(stackBody.textContent).toContain('Cloudflare');

        state.currentDomain = 'mail.sonatype.com';
        state.currentResult = result;
        const htmlOut = generateReportHTML();
        expect(htmlOut).toContain('MarkMonitor Inc.');
        expect(htmlOut).toContain('Valimail');
        expect(htmlOut).toContain('Pila tecnológica detectada');
        expect(htmlOut).toContain('FIPS');

        const mdOut = generateReportMarkdown();
        expect(mdOut).toContain('MarkMonitor Inc.');
        expect(mdOut).toContain('Valimail');
        expect(mdOut).toContain('## Pila tecnológica detectada');
        expect(mdOut).toContain('FIPS');
    });
});
