// @vitest-environment jsdom
import { describe, it, expect, beforeEach, afterEach, beforeAll } from 'vitest';
import { analyze, calculateScoreAndFindings, SCORE_WEIGHTS } from '../analyzer.js';
import { buildScoreMethod, renderScoreMethod } from './scoreMethod.js';
import { renderLookalikes } from './lookalikePanel.js';
import { generateReportHTML } from '../export.js';
import { state } from '../state.js';
import { setLanguage } from '../lang.js';
import { ensureLanguage } from '../i18n.js';

// Inglés y alemán se descargan bajo demanda.
beforeAll(() => Promise.all(['en', 'de'].map(ensureLanguage)));

const RSA_2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmBBYI7zVX1AV5i/TYH8ujMlXkMfD7YzBoRnf1b34d5hhBa0RG3k7GT5Z8irrBPeP/ZIxKEIn4okhyhpd2NY0OP1RQsEEzDSnVQL5MmtINeyxY0bBALRL/maj6EtXrKrpAQvkfPOlEo9U4mRDJaLb0D0G6nxmqbztSlHToGlgp6B9EvDV/NNgYYhBVCaqfzVoJqgRzes5elhnODddSCw4burNfq+375sHa5vSlf6nZ38hz6witOE1NZEhI1MYIwiQhsfVy3tav9mdbL/YcW0gBmXMjq/03QlAQS8pUL4ZwGPhPjnt/0Q3X6jYforhfLIraQIrVRPhp5a6ilstNaZ8TQIDAQAB';

// Proofpoint en el MX, reject e informes, DKIM de 2048 y solo DNSSEC en transporte:
// 0,60·100 + 0,25·100 + 0,15·25 = 88,75 → 89 (A).
function resultWith(mxHosts, dmarc = 'v=DMARC1; p=reject; rua=mailto:d@acme.com') {
    const result = analyze(mxHosts.map((host, i) => ({ priority: 10 + i, host })), 'v=spf1 -all', dmarc, {
        domain: 'acme.com', mtaSts: null, tlsRpt: null, srvRecords: {}, daneRecords: {},
        dnssec: { signed: true, hasDnskey: true, ad: true, validationKnown: true }
    });
    Object.assign(result, {
        spfLookups: 1,
        spfTree: { domain: 'acme.com', lookups: 1, error: null, children: [] },
        dkimRecords: { records: [{ selector: 's1', record: `v=DKIM1; k=rsa; p=${RSA_2048}` }] },
        bimiRecord: null, rblResults: [], awarenessResult: null
    });
    result.scoreCard = calculateScoreAndFindings(result);
    return result;
}

const textOf = (safe) => {
    const div = document.createElement('div');
    div.innerHTML = safe.toString();
    return div.textContent.replace(/\s+/g, ' ');
};

describe('"¿Cómo se calcula la nota?"', () => {
    afterEach(() => setLanguage('es'));

    it('enseña la cuenta de este dominio con sus números reales', () => {
        const result = resultWith(['mxa-1.gslb.pphosted.com']);
        expect(result.scoreCard.score).toBe(89);
        const text = textOf(buildScoreMethod(result, 'es'));
        expect(text).toContain('Suplantación 100 × 60 % + Filtrado entrante 100 × 25 % + Transporte 25 × 15 % = 88,75');
        expect(text).toContain('Nota: 89 (A)');
        expect(text).toContain('Por encima de lo habitual');
    });

    it('explica el tope cuando se aplica', () => {
        const result = resultWith(['mxa-1.gslb.pphosted.com'], 'v=DMARC1; p=none; rua=mailto:d@acme.com');
        const text = textOf(buildScoreMethod(result, 'es'));
        expect(text).toContain('Después se aplica un tope.');
        expect(text).toContain('Nota: 45 (D)');
    });

    it('dice cuándo un eje no aplica y se reparte su peso', () => {
        const text = textOf(buildScoreMethod(resultWith([]), 'es'));
        expect(text).toContain('Suplantación 100 × 100 % = 100');
        expect(text).toContain('su peso se reparte entre los demás');
    });

    it('los puntos de la tabla salen de las constantes del motor', () => {
        const div = document.createElement('div');
        div.innerHTML = buildScoreMethod(resultWith(['acme-com.mail.protection.outlook.com']), 'es').toString();
        const rowFor = (label) => [...div.querySelectorAll('tr')].find(tr => tr.textContent.includes(label));
        expect(rowFor('Solo filtrado nativo').querySelector('.score-method__points').textContent).toBe(String(SCORE_WEIGHTS.filterNative));
        expect(rowFor('Subdominios sin protección').querySelector('.score-method__points').textContent).toBe(`−${Math.abs(SCORE_WEIGHTS.dmarcSpNone)}`);
        expect(rowFor('DKIM no detectado').querySelector('.score-method__points').textContent).toBe('No evaluable');
    });

    it('explica qué significa cada letra y lo que no puntúa', () => {
        const text = textOf(buildScoreMethod(resultWith(['mxa-1.gslb.pphosted.com']), 'es'));
        for (const grade of ['A+ (95–100)', 'A (85–94)', 'B (70–84)', 'C (55–69)', 'D (40–54)', 'F (0–39)']) {
            expect(text).toContain(grade);
        }
        expect(text).toContain('61 dominios');
        expect(text).toContain('Dominios parecidos: lo que registran otros');
    });

    it('sale en el idioma pedido (en, de)', () => {
        const result = resultWith(['mxa-1.gslb.pphosted.com']);
        const en = textOf(buildScoreMethod(result, 'en'));
        expect(en).toContain('What it measures and what it does not');
        expect(en).toContain('Spoofing 100 × 60% + Inbound filtering 100 × 25% + Transport 25 × 15% = 88.75');
        const de = textOf(buildScoreMethod(result, 'de'));
        expect(de).toContain('Was gemessen wird und was nicht');
        expect(de).toContain('= 88,75');
    });

    it('renderScoreMethod pinta el cuerpo del modal en el idioma activo', () => {
        document.body.innerHTML = '<div id="score-method-body"></div>';
        setLanguage('de');
        renderScoreMethod(resultWith(['mxa-1.gslb.pphosted.com']));
        expect(document.getElementById('score-method-body').textContent).toContain('Die Note dieser Domain');
    });
});

describe('panel de dominios parecidos', () => {
    beforeEach(() => {
        document.body.innerHTML = '<span id="lookalike-badge"></span><div id="lookalike-body"></div>';
    });

    it('mientras busca, lo dice', () => {
        renderLookalikes(undefined);
        expect(document.getElementById('lookalike-body').textContent).toContain('Buscando dominios parecidos');
    });

    it('si la búsqueda falla, lo dice', () => {
        renderLookalikes(null);
        expect(document.getElementById('lookalike-body').textContent).toContain('No se pudo completar');
    });

    it('lista lo encontrado con su estado, y el badge cuenta los que reciben correo sin vínculo', () => {
        renderLookalikes({
            checked: 42,
            unresolved: 2,
            found: [
                { domain: 'acme-es.com', technique: 'combo', mx: ['mail.evil.example', 'mx2.evil.example'], ns: [], spf: null, kind: 'mx' },
                { domain: 'acrne.es', technique: 'homoglyph', mx: [], ns: [], kind: 'registered' },
                { domain: 'acme.com', technique: 'tld', mx: ['mx1.acme.es'], ns: [], kind: 'own' }
            ]
        });
        const body = document.getElementById('lookalike-body');
        expect(body.textContent).toContain('Se han comprobado 42 variantes');
        expect(body.textContent).toContain('2 variantes no se pudieron resolver');
        const text = (tr) => tr.textContent.replace(/\s+/g, ' ').trim();
        const rows = [...body.querySelectorAll(':scope > .lookalike-table-wrap tbody tr')].map(text);
        // Sin `age` ni `cert`, las columnas de registro y certificado quedan en "—".
        expect(rows[0]).toBe('acme-es.com País en el nombre mail.evil.example (+1) Bajo Recibe correo en un servidor propio o no reconocido · Sin SPF: lo que envíe no pasará la autenticación — —');
        expect(rows[1]).toContain('Propio');
        // Los registrados sin MX van plegados aparte, solo con dominio y técnica.
        const folded = body.querySelector('details.lookalike-more');
        expect(folded.open).toBe(false);
        expect(folded.querySelector('summary').textContent).toBe('Una variante más está registrada pero sin MX: hoy no recibe correo.');
        expect([...folded.querySelectorAll('tbody tr')].map(text)).toEqual(['acrne.es Homoglifo']);
        // Ninguno de riesgo alto ni medio: no hay nada que vigilar.
        expect(document.getElementById('lookalike-badge').textContent).toBe('Nada que vigilar');
    });

    it('si solo hay registrados sin MX, no los pliega', () => {
        renderLookalikes({
            checked: 10, unresolved: 0,
            found: [{ domain: 'acrne.es', technique: 'homoglyph', mx: [], ns: [], kind: 'registered' }]
        });
        const body = document.getElementById('lookalike-body');
        expect(body.querySelector('details')).toBeNull();
        expect(body.querySelector('tbody tr').textContent.replace(/\s+/g, ' ')).toContain('Bajo No recibe correo hoy');
        expect(document.getElementById('lookalike-badge').textContent).toBe('Nada que vigilar');
    });

    it('muestra el certificado de los que se miran en CT, con su tono y la nota', () => {
        renderLookalikes({
            checked: 10, unresolved: 0,
            found: [
                { domain: 'b.com', technique: 'tld', mx: ['m.x'], ns: [], kind: 'mx', cert: { status: 'checking' } },
                { domain: 'c.com', technique: 'tld', mx: ['m.x'], ns: [], kind: 'mx', cert: { status: 'unchecked' } },
                { domain: 'd.com', technique: 'tld', mx: ['m.x'], ns: [], kind: 'mx', cert: { status: 'none' } }
            ]
        });
        const cells = [...document.querySelectorAll('#lookalike-body tbody tr td:last-child .tag')];
        expect(cells.map(c => c.textContent)).toEqual(['comprobando…', 'No comprobado', 'Sin certificados vigentes']);
        expect(document.getElementById('lookalike-body').textContent).toContain('Los 3 primeros que reciben correo');
    });

    // El caso de acme.app: un certificado de hace unos días es alarma en un dominio
    // registrado hace un mes, y una renovación en uno registrado hace años.
    describe('certificado reciente según la antigüedad del dominio', () => {
        const recent = { status: 'recent', days: 5, issuer: "Let's Encrypt", notBefore: '2026-10-14T00:00:00Z' };
        const render = (f) => {
            renderLookalikes({ checked: 10, unresolved: 0, found: [{ domain: 'a.com', technique: 'tld', mx: ['m.x'], ns: [], kind: 'mx', ...f }] });
            const [age, cert] = [...document.querySelectorAll('#lookalike-body tbody tr td')].slice(-2);
            const tag = (td) => td.querySelector('.tag, .lookalike-age');
            return { age: tag(age), cert: tag(cert) };
        };

        it('dominio nuevo (RDAP): rojo en las dos columnas', () => {
            const { age, cert } = render({ cert: recent, age: { status: 'new', registered: '2026-09-16T00:00:00Z', days: 34 } });
            expect(age.textContent).toBe('Nuevo: hace 34 días');
            expect(age.className).toContain('tag--danger');
            expect(cert.textContent).toBe('Reciente: hace 5 días');
            expect(cert.className).toContain('tag--danger');
            expect(cert.getAttribute('title')).toBe("Let's Encrypt");
        });

        it('dominio antiguo (RDAP): la fecha de alta, y el certificado es una renovación', () => {
            const { age, cert } = render({ cert: recent, age: { status: 'old', registered: '2018-05-08T00:00:00Z', days: 3087 } });
            expect(age.textContent).toBe('8/5/2018');
            expect(age.classList.contains('tag')).toBe(false);
            expect(cert.textContent).toBe('Renovado hace 5 días');
            expect(cert.className).toContain('tag--warning');
        });

        it('sin RDAP pero con historial de certificados largo: también renovación', () => {
            const { age, cert } = render({ cert: { ...recent, firstSeen: '2021-03-01T00:00:00Z', firstSeenDays: 2058 }, age: { status: 'unknown' } });
            expect(age.textContent).toBe('Certificados desde 1/3/2021');
            expect(cert.textContent).toBe('Renovado hace 5 días');
        });

        it('sin saber la antigüedad: "emitido", sin alarma, y lo explica', () => {
            // Un historial corto no dice nada: puede ser un dominio antiguo sin web hasta ahora.
            const { age, cert } = render({ cert: { ...recent, firstSeen: '2026-10-14T00:00:00Z', firstSeenDays: 5 }, age: { status: 'unknown' } });
            expect(age.textContent).toBe('—');
            expect(age.getAttribute('title')).toContain('no publica la fecha de alta');
            expect(cert.textContent).toBe('Emitido hace 5 días');
            expect(cert.className).toContain('tag--warning');
            expect(cert.getAttribute('title')).toBe("Let's Encrypt · No se sabe si el dominio es nuevo: puede ser una renovación.");
        });

        it('hoy y hace 1 día', () => {
            expect(render({ cert: { ...recent, days: 0 }, age: { status: 'new', registered: '2026-10-18T00:00:00Z', days: 1 } }).cert.textContent).toBe('Reciente: hoy');
            expect(render({ cert: recent, age: { status: 'new', registered: '2026-10-18T00:00:00Z', days: 1 } }).age.textContent).toBe('Nuevo: hace 1 día');
        });

        it('explica de dónde sale la fecha y qué no puede saberse', () => {
            render({ cert: recent, age: { status: 'checking' } });
            const text = document.getElementById('lookalike-body').textContent;
            expect(text).toContain('menos de 90 días');
            expect(text).toContain('puede haber cambiado de dueño');
        });
    });

    describe('veredicto de riesgo', () => {
        const sample = () => ({
            checked: 27, unresolved: 0,
            found: [
                { domain: 'acme.io', technique: 'tld', mx: ['route1.mx.cloudflare.net'], spf: 'v=spf1 include:_spf.mx.cloudflare.net ~all', ns: [], kind: 'mx', age: { status: 'unknown' } },
                { domain: 'acme.online', technique: 'tld', mx: ['mail.acme.online'], spf: 'v=spf1 ip4:192.0.2.1 ~all', ns: [], kind: 'mx', age: { status: 'new', registered: '2026-09-16T00:00:00Z', days: 34 } },
                { domain: 'amce.app', technique: 'transposition', mx: ['smtp.google.com'], spf: 'v=spf1 include:_spf.google.com ~all', ns: [], kind: 'mx', age: { status: 'old', registered: '2026-01-27T00:00:00Z', days: 266 } },
                { domain: 'acmeapp.com', technique: 'combo', mx: ['aspmx.l.google.com'], ns: [], kind: 'own' }
            ]
        });
        const rows = () => [...document.querySelectorAll('#lookalike-body > .lookalike-table-wrap tbody tr')];

        it('ordena por riesgo y cada fila dice su nivel y por qué', () => {
            renderLookalikes(sample());
            const risk = rows().map(tr => tr.querySelector('.lookalike-risk'));
            expect(rows().map(tr => tr.cells[0].textContent)).toEqual(['acme.online', 'amce.app', 'acme.io', 'acmeapp.com']);
            expect(risk.map(td => td.querySelector('.tag').textContent)).toEqual(['Alto', 'Medio', 'Bajo', 'Propio']);
            expect(risk.map(td => td.querySelector('.tag').className.match(/tag--\w+/)[0])).toEqual(['tag--danger', 'tag--warning', 'tag--unknown', 'tag--provider']);
            expect(risk[0].querySelector('.lookalike-reasons').textContent)
                .toBe('Registrado hace 34 días · Recibe correo en un servidor propio o no reconocido · Su SPF autoriza envíos (servidores propios)');
            expect(risk[1].querySelector('.lookalike-reasons').textContent)
                .toBe('Buzones en Google Workspace: envía y recibe como una cuenta real · Registrado el 27/1/2026');
            expect(document.getElementById('lookalike-body').textContent).toContain('El riesgo sale de reglas fijas');
        });

        it('la insignia cuenta los de riesgo alto; sin ellos, los de medio', () => {
            renderLookalikes(sample());
            const badge = document.getElementById('lookalike-badge');
            expect(badge.textContent).toBe('1 de riesgo alto');
            expect(badge.className).toContain('panel__badge--danger');
            const sinAlto = sample();
            sinAlto.found.splice(1, 1);
            renderLookalikes(sinAlto);
            expect(badge.textContent).toBe('1 a vigilar');
            expect(badge.className).toContain('panel__badge--warning');
        });

        it('con un parecido de riesgo alto, explica encima de la tabla por qué importa', () => {
            renderLookalikes(sample());
            const alerts = [...document.querySelectorAll('#lookalike-body .lookalike-alert')];
            expect(alerts).toHaveLength(1);
            expect(alerts[0].querySelector('strong').textContent).toBe('⚠ acme.online se registró hace poco y puede enviar correo: conviene revisarlo.');
            // No acusa a nadie: el dominio puede ser de un tercero legítimo.
            expect(alerts[0].textContent).toContain('no dicen quién lo registró ni para qué');
            expect(alerts[0].textContent).not.toContain('ataque');
            // Va antes de la tabla.
            expect(alerts[0].nextElementSibling.classList.contains('lookalike-table-wrap')).toBe(true);
        });

        it('sin riesgo alto no hay aviso', () => {
            const sinAlto = sample();
            sinAlto.found.splice(1, 1);
            renderLookalikes(sinAlto);
            expect(document.querySelector('#lookalike-body .lookalike-alert')).toBeNull();
        });

        it('varios nuevos van juntos, en plural; un homoglifo antiguo que envía, aparte', () => {
            const nuevo = (domain) => ({ domain, technique: 'tld', mx: ['mail.x.com'], spf: 'v=spf1 a -all', ns: [], kind: 'mx', age: { status: 'new', registered: '2026-10-01T00:00:00Z', days: 19 } });
            renderLookalikes({
                checked: 30, unresolved: 0,
                found: [
                    nuevo('acme.online'), nuevo('acme.shop'),
                    { domain: 'acrne.com', technique: 'homoglyph', mx: ['acrne-com.mail.protection.outlook.com'], ns: [], kind: 'mx', age: { status: 'old', registered: '2025-01-01T00:00:00Z', days: 600 } }
                ]
            });
            const titles = [...document.querySelectorAll('#lookalike-body .lookalike-alert strong')].map(e => e.textContent);
            expect(titles).toEqual([
                '⚠ acme.online y acme.shop se registraron hace poco y pueden enviar correo: conviene revisarlos.',
                '⚠ acrne.com es casi idéntico a la vista y puede enviar correo autenticado.'
            ]);
        });

        it('el aviso escapa el nombre del dominio', () => {
            renderLookalikes({ checked: 1, unresolved: 0, found: [{ domain: '<img src=x onerror=alert(1)>.com', technique: 'tld', mx: ['m.x'], spf: 'v=spf1 a -all', ns: [], kind: 'mx', age: { status: 'new', registered: '2026-10-01T00:00:00Z', days: 19 } }] });
            expect(document.querySelector('#lookalike-body .lookalike-alert img')).toBeNull();
            expect(document.querySelector('#lookalike-body .lookalike-alert').textContent).toContain('<img src=x');
        });

        it('no muestra el botón manual «Es nuestro» y avisa si un parecido propio está abierto a suplantación', () => {
            renderLookalikes({
                checked: 5,
                unresolved: 0,
                found: [
                    { domain: 'acme.net', technique: 'tld', mx: ['mx.acme.es'], spf: 'v=spf1 -all', dmarc: 'v=DMARC1; p=reject', ns: [], kind: 'own', ownReason: 'ns' },
                    { domain: 'acme.org', technique: 'tld', mx: ['mx.acme.es'], spf: 'v=spf1 include:_spf.google.com ~all', dmarc: null, ns: [], kind: 'own', ownReason: 'ns' }
                ]
            });
            expect(document.querySelector('[data-own-lookalike]')).toBeNull();
            expect(document.getElementById('lookalike-body').textContent).toContain('Bloqueado defensivamente');
            expect(document.getElementById('lookalike-body').textContent).toContain('Sin DMARC en enforcement');
        });

        it('mientras llega la fecha de registro, "evaluando" y la insignia espera', () => {
            renderLookalikes({ checked: 5, unresolved: 0, found: [{ domain: 'a.com', technique: 'tld', mx: ['mail.a.com'], spf: null, ns: [], kind: 'mx', age: { status: 'checking' } }] });
            expect(rows()[0].querySelector('.lookalike-risk .tag').textContent).toBe('evaluando…');
            expect(document.getElementById('lookalike-badge').textContent).toBe('...');
        });

        it('escapa el proveedor y los servicios que vienen del DNS de terceros', () => {
            renderLookalikes({ checked: 1, unresolved: 0, found: [{ domain: 'a.com', technique: 'tld', mx: ['mail.a.com'], spf: 'v=spf1 include:<img src=x onerror=alert(1)>.example -all', ns: [], kind: 'mx' }] });
            expect(document.querySelector('#lookalike-body img')).toBeNull();
        });
    });

    it('una sola variante sin resolver va en singular', () => {
        renderLookalikes({ checked: 10, unresolved: 1, found: [] });
        expect(document.getElementById('lookalike-body').textContent).toContain('1 variante no se pudo resolver');
    });

    it('parte los nombres por los puntos, no letra a letra', () => {
        renderLookalikes({
            checked: 1, unresolved: 0,
            found: [{ domain: 'salesforce.net', technique: 'tld', mx: ['salesforce-net.mail.protection.outlook.com', 'mx2.example'], ns: [], kind: 'mx' }]
        });
        const mx = document.querySelector('#lookalike-body .lookalike-mx');
        expect(mx.textContent).toBe('salesforce-net.mail.protection.outlook.com (+1)');
        expect(mx.querySelectorAll('wbr')).toHaveLength(4);
        // El parecido, en cambio, va entero: es corto y partido se leía peor.
        expect(document.querySelector('#lookalike-body .lookalike-domain').querySelectorAll('wbr')).toHaveLength(0);
    });

    it('escapa lo que viene del DNS de terceros', () => {
        renderLookalikes({
            checked: 1, unresolved: 0,
            found: [{ domain: 'acme.com', technique: 'tld', mx: ['<img src=x onerror=alert(1)>'], ns: [], kind: 'mx' }]
        });
        expect(document.querySelector('#lookalike-body img')).toBeNull();
    });
});

describe('informe exportado', () => {
    it('lleva la cuenta de la nota y los dominios parecidos', () => {
        const result = resultWith(['mxa-1.gslb.pphosted.com']);
        result.lookalikeResult = {
            checked: 40, unresolved: 0,
            found: [{ domain: 'acme-com.com', technique: 'combo', mx: ['mail.evil.example'], ns: [], kind: 'mx' }]
        };
        state.currentResult = result;
        state.currentDomain = 'acme.com';
        const div = document.createElement('div');
        div.innerHTML = generateReportHTML().toString();
        const text = div.textContent.replace(/\s+/g, ' ');
        expect(text).toContain('Cómo se calcula la nota');
        expect(text).toContain('= 88,75');
        expect(text).toContain('Dominios parecidos de riesgo alto / medio: 0 / 0');
        expect(text).toContain('acme-com.com');
    });

    it('lleva la antigüedad de los parecidos y solo pone en rojo la alarma', () => {
        const result = resultWith(['mxa-1.gslb.pphosted.com']);
        const recent = { status: 'recent', days: 5, issuer: "Let's Encrypt", notBefore: '2026-10-14T00:00:00Z' };
        result.lookalikeResult = {
            checked: 40, unresolved: 0,
            found: [
                { domain: 'acme.online', technique: 'tld', mx: ['m.x'], spf: 'v=spf1 a -all', ns: [], kind: 'mx', cert: recent, age: { status: 'new', registered: '2026-09-16T00:00:00Z', days: 34 } },
                { domain: 'acrne.com', technique: 'homoglyph', mx: ['m.x'], ns: [], kind: 'mx', cert: recent, age: { status: 'old', registered: '2018-05-08T00:00:00Z', days: 3087 } }
            ]
        };
        state.currentResult = result;
        state.currentDomain = 'acme.com';
        const div = document.createElement('div');
        div.innerHTML = generateReportHTML().toString();
        const rows = [...div.querySelectorAll('tr')].filter(tr => /acme\.online|acrne\.com/.test(tr.textContent));
        const cells = rows.map(tr => [...tr.cells].slice(-2));
        expect(cells[0].map(td => td.textContent)).toEqual(['Nuevo: hace 34 días', "Reciente: hace 5 días · Let's Encrypt"]);
        expect(cells[0].every(td => td.style.color === 'rgb(220, 38, 38)')).toBe(true);
        expect(cells[1].map(td => td.textContent)).toEqual(['8/5/2018', "Renovado hace 5 días · Let's Encrypt"]);
        expect(cells[1].some(td => td.style.color === 'rgb(220, 38, 38)')).toBe(false);
        expect(div.textContent).toContain('Registrado');
        // El veredicto: alto el nuevo; el homoglifo antiguo, sin SPF ni buzones, no puede
        // enviar y queda en bajo. El resumen cuenta alto / medio.
        const risk = rows.map(tr => tr.cells[3]);
        expect(risk[0].querySelector('strong').textContent).toBe('Alto');
        expect(risk[0].querySelector('strong').style.color).toBe('rgb(220, 38, 38)');
        expect(risk[1].querySelector('strong').textContent).toBe('Bajo');
        expect(div.textContent.replace(/\s+/g, ' ')).toContain('Dominios parecidos de riesgo alto / medio: 1 / 0');
        // El aviso del de riesgo alto, en el resumen ejecutivo y en la sección.
        const text = div.textContent.replace(/\s+/g, ' ');
        expect(text.split('acme.online se registró hace poco y puede enviar correo: conviene revisarlo.').length - 1).toBe(2);
        expect(text).toContain('no dicen quién lo registró ni para qué');
    });
});
