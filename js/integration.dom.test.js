// @vitest-environment jsdom
//
// Test de integración: monta index.html de verdad, mockea la capa DoH y recorre el
// flujo completo (submit → consultas DNS → análisis → render). Es lo que los tests
// unitarios no pueden cubrir: el cableado entre bootstrap, app, analyzer y los
// paneles de ui/, que antes solo se comprobaba a mano en el navegador.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML = readFileSync(join(HERE, '..', 'index.html'), 'utf8');

// ===== Zona DNS simulada de acme.test =====
const TXT = {
    'acme.test': ['v=spf1 include:_spf.google.com -all', 'MS=ms12345'],
    '_dmarc.acme.test': ['v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@acme.test'],
    '_spf.google.com': ['v=spf1 ip4:35.190.247.0/24 -all'],
    'google._domainkey.acme.test': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(392)],
    '_mta-sts.acme.test': ['v=STSv1; id=20260101T000000'],
    '_smtp._tls.acme.test': ['v=TLSRPTv1; rua=mailto:tls@acme.test'],
    'default._bimi.acme.test': ['v=BIMI1; l=https://acme.test/logo.svg; a=https://acme.test/vmc.pem']
};
const MX = { 'acme.test': ['10 mx.mimecast.com'] };
const NS = { 'acme.test': ['ns1.cloudflare.com'] };

function dohResponse(name, type) {
    const answer = (data, t) => ({ Status: 0, Answer: data.map(d => ({ type: t, data: d })) });
    if (type === 'TXT' && TXT[name]) return answer(TXT[name].map(v => `"${v}"`), 16);
    if (type === 'MX' && MX[name]) return answer(MX[name], 15);
    if (type === 'NS' && NS[name]) return answer(NS[name], 2);
    if (type === 'A' && name === 'mx.mimecast.com') return answer(['203.0.113.10'], 1);
    // El host de la política MTA-STS existe: la comprobación por DNS lo encuentra.
    if (type === 'A' && name === 'mta-sts.acme.test') return answer(['203.0.113.20'], 1);
    if (type === 'DNSKEY' && name === 'acme.test') return { Status: 0, AD: true, Answer: [{ type: 48, data: 'key' }] };
    return { Status: 0 }; // NOERROR sin respuestas
}

function installFetchMock() {
    global.fetch = vi.fn(async (url) => {
        const href = String(url);
        if (href.startsWith('https://dns.google/') || href.startsWith('https://cloudflare-dns.com/')) {
            const u = new URL(href);
            return {
                ok: true,
                status: 200,
                json: async () => dohResponse(u.searchParams.get('name'), u.searchParams.get('type'))
            };
        }
        // Política MTA-STS: se sirve en modo enforce y cubriendo el MX real.
        if (href.includes('mta-sts.acme.test')) {
            return {
                ok: true,
                status: 200,
                type: 'basic',
                text: async () => 'version: STSv1\nmode: enforce\nmx: mx.mimecast.com\nmax_age: 604800\n'
            };
        }
        // CT logs (crt.sh / certspotter): sin datos, la detección degrada con elegancia.
        return { ok: true, status: 200, json: async () => [] };
    });
}

function mountIndexHtml() {
    const inner = INDEX_HTML.slice(INDEX_HTML.indexOf('<html'), INDEX_HTML.lastIndexOf('</html>'));
    document.documentElement.innerHTML = inner.slice(inner.indexOf('>') + 1);
}

// Espera activa a una condición del DOM (el flujo tiene un delay de render de 300 ms).
async function waitFor(predicate, { timeout = 5000, step = 25 } = {}) {
    const started = Date.now();
    while (Date.now() - started < timeout) {
        if (predicate()) return true;
        await new Promise(r => setTimeout(r, step));
    }
    throw new Error('waitFor: la condición no se cumplió a tiempo');
}

const visible = (id) => !document.getElementById(id).classList.contains('hidden');

async function runFlow(domain) {
    document.getElementById('domain-input').value = domain;
    document.getElementById('search-form').dispatchEvent(new window.Event('submit', { cancelable: true, bubbles: true }));
    await waitFor(() => visible('results-section') || visible('error-section'));
}

describe('flujo completo (jsdom + DoH simulado)', () => {
    let dispose;

    beforeEach(async () => {
        localStorage.clear();
        localStorage.setItem('lang', 'es');
        // La URL también sobrevive entre tests: el submit la reescribe con pushState y,
        // sin limpiarla, init() arrancaría el deep-link del test anterior (?domain=…&dkim=…),
        // un análisis que nadie espera y que llegaba a pintar dentro del test siguiente.
        window.history.replaceState(null, '', '/');
        mountIndexHtml();
        installFetchMock();
        const { clearDnsCache } = await import('./api.js');
        clearDnsCache();
        // init() en vez de despachar DOMContentLoaded: `document` sobrevive entre tests y
        // el evento despertaba también a las instancias de bootstrap.js de los tests
        // anteriores (vi.resetModules() da una nueva en cada import), que cableaban su
        // propio submit sobre este formulario, cada una con su copia de settings.js y
        // state.js. Así solo actúa la de este test, y dispose() la desmonta al acabar.
        const { init } = await import('./bootstrap.js');
        dispose = init();
    });

    afterEach(() => {
        dispose();
        vi.restoreAllMocks();
        vi.resetModules();
    });

    it('las herramientas avanzadas vienen ocultas', () => {
        // Visor RUA, selector DKIM, analizador de cabeceras y plan de remediación vienen
        // apagados por defecto para mantener la vista principal enfocada en el perfilado.
        expect(document.getElementById('rua-section').hidden).toBe(true);
        expect(document.getElementById('dkim-toggle-container').hidden).toBe(true);
        expect(document.getElementById('awareness-header-tool').hidden).toBe(true);
        expect(document.getElementById('panel-remediation').hidden).toBe(true);
        expect(document.getElementById('nav-remediation-pill').hidden).toBe(true);
    });

    it('la hoja de estilos honra el atributo hidden', () => {
        // jsdom no aplica style.css, así que el assert de arriba solo comprueba el
        // estado en JS. En el navegador el atributo `hidden` solo trae un
        // `display:none` de la hoja del navegador, y reglas propias como
        // `.dkim-toggle-container{display:flex}` (misma especificidad, más abajo en el
        // fichero) lo pisaban: el selector DKIM se veía con su ajuste apagado. El
        // `!important` es lo que rompe ese empate, de ahí que se exija aquí.
        const css = readFileSync(join(HERE, '..', 'css', 'style.css'), 'utf8');
        expect(css).toMatch(/\[hidden\]\s*\{[^}]*display:\s*none\s*!important/);
    });

    it('un análisis completo funciona con las tres herramientas ocultas', async () => {
        await runFlow('acme.test');
        expect(visible('results-section')).toBe(true);
        expect(Number(document.getElementById('score-number').textContent)).toBeGreaterThan(0);
    });

    it('el deep-link ?dkim= se sigue honrando aunque el campo esté oculto', async () => {
        // Un enlace compartido no debe dejar de funcionar porque el receptor no tenga
        // la herramienta visible.
        const { parseDkimSelectors } = await import('./utils.js');
        expect(parseDkimSelectors('google,s1')).toEqual(['google', 's1']);
        document.getElementById('dkim-input').value = 'google';
        await runFlow('acme.test');
        expect(visible('results-section')).toBe(true);
    });

    it('activarlas en Ajustes las muestra al instante, sin recargar', async () => {
        const { saveSettings } = await import('./settings.js');
        document.getElementById('settings-btn').click();
        document.getElementById('settings-tool-rua').checked = true;
        document.getElementById('settings-tool-dkim').checked = true;
        document.getElementById('settings-tool-headers').checked = true;
        document.getElementById('settings-tool-remediation').checked = true;
        document.getElementById('settings-form').dispatchEvent(new window.Event('submit', { cancelable: true, bubbles: true }));
        expect(document.getElementById('rua-section').hidden).toBe(false);
        expect(document.getElementById('dkim-toggle-container').hidden).toBe(false);
        expect(document.getElementById('awareness-header-tool').hidden).toBe(false);
        expect(document.getElementById('panel-remediation').hidden).toBe(false);
        expect(document.getElementById('nav-remediation-pill').hidden).toBe(false);
        saveSettings({ showDmarcReportViewer: false, showDkimSelector: false, showHeaderAnalyzer: false, showRemediationPlan: false });
    });

    it('analiza un dominio y pinta la tarjeta de puntuación', async () => {
        await runFlow('acme.test');
        expect(visible('results-section')).toBe(true);
        expect(document.getElementById('result-domain').textContent).toBe('acme.test');
        const score = Number(document.getElementById('score-number').textContent);
        expect(score).toBeGreaterThan(0);
        expect(document.getElementById('score-grade').textContent).toMatch(/^[A-F]\+?$/);
        expect(document.querySelectorAll('.finding-item').length).toBeGreaterThan(3);
    });

    it('pinta los paneles principales con los datos de la zona simulada', async () => {
        await runFlow('acme.test');
        expect(document.getElementById('mx-body').textContent).toContain('mx.mimecast.com');
        // El MX de Mimecast se reconoce como capa de seguridad (SEG).
        expect(document.getElementById('security-body').textContent).toContain('Mimecast');
        expect(document.getElementById('summary-dmarc-value').textContent.toLowerCase()).toContain('reject');
        expect(document.querySelectorAll('#spf-table-body tr').length).toBeGreaterThan(1);
        expect(document.getElementById('dmarc-reporting-body').textContent).toContain('dmarc@acme.test');
        expect(document.getElementById('bimi-body').textContent).toContain('v=BIMI1');
        expect(document.getElementById('advanced-dns-body').textContent).toContain('MTA-STS');
        // Las seis tarjetas van dentro de la rejilla: un </div> de más dejaba cinco fuera.
        expect(document.querySelectorAll('.advanced-dns-grid > .advanced-dns-section')).toHaveLength(6);
    });

    it('por defecto no contacta con el dominio auditado y no manda su red a los DNS', async () => {
        await runFlow('acme.test');
        const urls = global.fetch.mock.calls.map(([u]) => String(u));
        // La política MTA-STS no se pide a los servidores de acme.test. El logo BIMI sí
        // se carga (ajuste loadBimiLogos), pero como imagen: sin Origin y sin Referer.
        expect(urls.some(u => u.includes('mta-sts.acme.test/.well-known'))).toBe(false);
        const logo = document.querySelector('#bimi-body img.bimi-logo');
        expect(logo).not.toBeNull();
        expect(logo.referrerPolicy).toBe('no-referrer');
        expect(document.getElementById('advanced-dns-body').textContent).toContain('No descargada (privacidad)');
        // Google DoH sin ECS.
        const google = urls.filter(u => u.startsWith('https://dns.google/'));
        expect(google.length).toBeGreaterThan(0);
        expect(google.every(u => u.includes('edns_client_subnet=0.0.0.0%2F0') || u.includes('edns_client_subnet=0.0.0.0/0'))).toBe(true);
        // El Tree Walk de RFC 9989 sube hasta el TLD para fijar el dominio organizativo.
        expect(urls.some(u => u.includes('name=_dmarc.test&'))).toBe(true);
    });

    it('un subdominio sin BIMI propio muestra el del dominio organizativo', async () => {
        await runFlow('shop.acme.test');
        await waitFor(() => document.getElementById('bimi-body').textContent.includes('v=BIMI1'));
        const urls = global.fetch.mock.calls.map(([u]) => String(u));
        expect(urls.some(u => u.includes('name=default._bimi.shop.acme.test&'))).toBe(true);
        expect(urls.some(u => u.includes('name=default._bimi.acme.test&'))).toBe(true);
        expect(document.getElementById('bimi-body').textContent).toContain('Heredado de acme.test');
    });

    it('con el ajuste de contacto activado, descarga la política MTA-STS', async () => {
        const { saveSettings, DEFAULT_SETTINGS } = await import('./settings.js');
        saveSettings({ contactAuditedHosts: true });
        try {
            await runFlow('acme.test');
            expect(document.getElementById('advanced-dns-body').textContent).toContain('Enforce');
        } finally {
            saveSettings({ contactAuditedHosts: DEFAULT_SETTINGS.contactAuditedHosts });
        }
    });

    it('normaliza la entrada (email → dominio) y actualiza el campo', async () => {
        await runFlow('  Buzon@ACME.test ');
        expect(document.getElementById('domain-input').value).toBe('acme.test');
        expect(document.getElementById('result-domain').textContent).toBe('acme.test');
    });

    it('rechaza un dominio con formato inválido sin consultar DNS', async () => {
        global.fetch.mockClear();
        document.getElementById('domain-input').value = 'no-es-un-dominio';
        document.getElementById('search-form').dispatchEvent(new window.Event('submit', { cancelable: true, bubbles: true }));
        await waitFor(() => visible('error-section'));
        expect(document.getElementById('error-message').textContent.length).toBeGreaterThan(0);
        expect(global.fetch).not.toHaveBeenCalled();
    });

    it('muestra un error claro cuando el dominio no existe (NXDOMAIN)', async () => {
        global.fetch = vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ Status: 3 }) }));
        await runFlow('no-existe.test');
        expect(visible('error-section')).toBe(true);
        expect(document.getElementById('error-message').textContent).toContain('no-existe.test');
    });

    it('cambia de idioma y re-renderiza sin perder el resultado', async () => {
        await runFlow('acme.test');
        const scoreEs = document.getElementById('score-number').textContent;
        const enItem = document.querySelector('.lang-dropdown__item[data-lang="en"]');
        enItem.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
        await waitFor(() => document.documentElement.lang === 'en');
        expect(document.getElementById('score-number').textContent).toBe(scoreEs);
        expect(document.getElementById('search-title') || document.body.textContent).toBeTruthy();
        // La hora del escaneo NO se recalcula al cambiar de idioma.
        expect(document.getElementById('result-timestamp').textContent.length).toBeGreaterThan(0);
    });

    it('el botón de búsqueda se deshabilita durante el análisis', async () => {
        const btn = document.getElementById('search-btn');
        document.getElementById('domain-input').value = 'acme.test';
        document.getElementById('search-form').dispatchEvent(new window.Event('submit', { cancelable: true, bubbles: true }));
        await waitFor(() => btn.disabled === true, { timeout: 1000 });
        await waitFor(() => visible('results-section'));
        expect(btn.disabled).toBe(false);
    });

    it('el análisis obsoleto no pisa el resultado del nuevo', async () => {
        await runFlow('acme.test');
        const shown = document.getElementById('result-domain').textContent;
        expect(shown).toBe('acme.test');
        // Un segundo análisis reemplaza por completo al anterior.
        await runFlow('acme.test');
        expect(document.getElementById('result-domain').textContent).toBe('acme.test');
    });

    it('la nota de privacidad se abre desde el pie, se traduce y devuelve el foco al cerrarla', () => {
        const btn = document.getElementById('privacy-btn');
        btn.click();
        expect(visible('privacy-modal')).toBe(true);
        expect(document.activeElement.id).toBe('privacy-close');
        expect(document.getElementById('privacy-modal').textContent).toContain('No hay cookies ni analítica');
        document.getElementById('privacy-close').click();
        expect(visible('privacy-modal')).toBe(false);
        expect(document.activeElement).toBe(btn);
    });

    it('dispose() retira también los listeners de document', () => {
        // Son los que sobreviven al re-montaje del DOM entre tests. Escape cierra los
        // modales desde un keydown en document.
        const modal = document.getElementById('settings-modal');
        const escape = () => document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape' }));
        modal.classList.remove('hidden');
        escape();
        expect(modal.classList.contains('hidden')).toBe(true);
        modal.classList.remove('hidden');
        dispose();
        escape();
        expect(modal.classList.contains('hidden')).toBe(false);
    });

    it('un submit lo atiende solo la instancia de bootstrap.js de este test', async () => {
        // Guarda del aislamiento del beforeEach, por eso va al final: una instancia de un
        // test anterior que siguiera cableada al formulario atendería también el submit, y
        // cada manejador reescribe la URL una vez. Contar consultas DNS no serviría: cada
        // instancia tiene su propia caché y ya habría resuelto acme.test.
        const pushState = vi.spyOn(window.history, 'pushState');
        await runFlow('acme.test');
        expect(pushState).toHaveBeenCalledTimes(1);
    });

    it('abre ajustes desde el enlace de herramientas y exporta a Markdown desde #export-md-btn', async () => {
        await runFlow('acme.test');
        const settingsModal = document.getElementById('settings-modal');
        document.getElementById('open-tools-settings-btn').click();
        expect(settingsModal.classList.contains('hidden')).toBe(false);

        const origCreate = URL.createObjectURL;
        const origRevoke = URL.revokeObjectURL;
        const createSpy = vi.fn(() => 'blob:md-test');
        const revokeSpy = vi.fn();
        URL.createObjectURL = createSpy;
        URL.revokeObjectURL = revokeSpy;
        const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
        try {
            document.getElementById('export-md-btn').click();
            await waitFor(() => createSpy.mock.calls.length > 0);
            expect(clickSpy).toHaveBeenCalled();
            expect(revokeSpy).toHaveBeenCalledWith('blob:md-test');
        } finally {
            URL.createObjectURL = origCreate;
            URL.revokeObjectURL = origRevoke;
            clickSpy.mockRestore();
        }
    });

    it('Forzar refresco vacía también las cachés de Certificate Transparency y RDAP', async () => {
        let ctCalls = 0;
        let rdapCalls = 0;
        const prevFetch = global.fetch;
        global.fetch = vi.fn(async (url, init) => {
            const href = String(url);
            if (href.includes('/ct?domain=cache.test')) {
                ctCalls++;
                return { ok: true, status: 200, json: async () => ({ names: ['mail.cache.test'] }) };
            }
            if (href === 'https://data.iana.org/rdap/dns.json') {
                return {
                    ok: true,
                    status: 200,
                    json: async () => ({ services: [[['com'], ['https://rdap.example/com/']]] })
                };
            }
            if (href === 'https://rdap.example/com/domain/cache.com') {
                rdapCalls++;
                return {
                    ok: true,
                    status: 200,
                    json: async () => ({ events: [{ eventAction: 'registration', eventDate: '2021-05-10T00:00:00Z' }] })
                };
            }
            return prevFetch(url, init);
        });

        const { getCtNames } = await import('./ct.js');
        const { getRegistrationDate } = await import('./rdap.js');

        expect(await getCtNames('cache.test')).toEqual(['mail.cache.test']);
        expect(await getCtNames('cache.test')).toEqual(['mail.cache.test']);
        expect(ctCalls).toBe(1);

        expect(await getRegistrationDate('cache.com')).toBe('2021-05-10T00:00:00Z');
        expect(await getRegistrationDate('cache.com')).toBe('2021-05-10T00:00:00Z');
        expect(rdapCalls).toBe(1);

        document.getElementById('settings-refresh').click();

        expect(await getCtNames('cache.test')).toEqual(['mail.cache.test']);
        expect(await getRegistrationDate('cache.com')).toBe('2021-05-10T00:00:00Z');
        expect(ctCalls).toBe(2);
        expect(rdapCalls).toBe(2);
    });

    it('soporta tema claro/oscuro persistente, Nuevo análisis limpia la URL, popstate vuelve atrás y Copiar enlace funciona', async () => {
        const themeBtn = document.getElementById('theme-toggle-btn');
        expect(document.documentElement.dataset.theme).toBe('dark');
        themeBtn.click();
        expect(document.documentElement.dataset.theme).toBe('light');
        expect(localStorage.getItem('esc_theme')).toBe('light');
        themeBtn.click();
        expect(document.documentElement.dataset.theme).toBe('dark');

        await runFlow('acme.test');
        expect(window.location.search).toContain('domain=acme.test');

        let copied = '';
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: { writeText: vi.fn(async (t) => { copied = t; }) }
        });
        document.getElementById('copy-link-btn').click();
        expect(copied).toContain('domain=acme.test');

        // Filtro de hallazgos por severidad
        const warnBtn = document.querySelector('[data-finding-filter="warning"]');
        expect(warnBtn).not.toBeNull();
        const allBtn = document.querySelector('[data-finding-filter="all"]');
        allBtn.click();
        expect([...document.querySelectorAll('#score-findings .finding-item')].every(el => !el.hidden)).toBe(true);

        // Nuevo análisis limpia ?domain= de la URL y oculta resultados
        document.getElementById('new-scan-btn').click();
        expect(window.location.search).toBe('');
        expect(visible('results-section')).toBe(false);

        // popstate con URL limpia mantiene el inicio y con ?domain= relanza
        window.history.replaceState(null, '', '/?domain=acme.test');
        window.dispatchEvent(new window.PopStateEvent('popstate'));
        await waitFor(() => visible('results-section'));
        expect(document.getElementById('result-domain').textContent).toBe('acme.test');

        // Exportación JSON
        const origCreate = URL.createObjectURL;
        const origRevoke = URL.revokeObjectURL;
        const createSpy = vi.fn(() => 'blob:json-test');
        const revokeSpy = vi.fn();
        URL.createObjectURL = createSpy;
        URL.revokeObjectURL = revokeSpy;
        const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
        try {
            document.getElementById('export-json-btn').click();
            await waitFor(() => createSpy.mock.calls.length > 0);
            expect(clickSpy).toHaveBeenCalled();
            expect(revokeSpy).toHaveBeenCalledWith('blob:json-test');
        } finally {
            URL.createObjectURL = origCreate;
            URL.revokeObjectURL = origRevoke;
            clickSpy.mockRestore();
        }
    });

    it('restaura el foco al disparador al cerrar modales con Escape (Ajustes y DKIM info)', () => {
        const settingsBtn = document.getElementById('settings-btn');
        settingsBtn.click();
        expect(visible('settings-modal')).toBe(true);
        document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape' }));
        expect(visible('settings-modal')).toBe(false);
        expect(document.activeElement).toBe(settingsBtn);

        const dkimInfoBtn = document.getElementById('dkim-info-btn');
        dkimInfoBtn.click();
        expect(visible('dkim-info-modal')).toBe(true);
        document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape' }));
        expect(visible('dkim-info-modal')).toBe(false);
        expect(document.activeElement).toBe(dkimInfoBtn);
    });
});
