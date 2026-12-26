// bootstrap.js
// Punto de entrada de la aplicación: cablea el DOM (formulario, idioma, modales,
// exportación) y delega TODA la lógica de análisis en app.js. Vive separado para que
// app.js quede como orquestación pura y testeable sin navegador: antes este bloque
// de ~250 líneas era la razón de que app.js tuviera un 36% de cobertura.
import { runAnalysis, cancelAnalysis, state } from './app.js';
import { renderResults, showSection, closeKbModal, translateDOM, analyzeHeaders } from './ui.js';
import { copyReportToDocs } from './docsExport.js';
import { KB } from './knowledge.js';
import { setLanguage } from './lang.js';
import { normalizeDomain, parseDkimSelectors } from './utils.js';
import { getSettings, saveSettings, ADVANCED_TOOLS, primaryResolverOrigin } from './settings.js';
import { initDmarcReportPanel } from './ui/dmarcReportPanel.js';
import { clearDnsCache } from './api.js';
import { clearCtCache } from './ct.js';
import { clearRdapCache } from './rdap.js';
import { translations, ensureLanguage } from './i18n.js';
import { getLanguage, getStoredLanguage } from './lang.js';

// Service worker: solo bajo http(s). Con file:// el navegador lo rechaza, y en
// desarrollo local sí interesa tenerlo para probar el modo sin conexión.
if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('sw.js').catch(err => {
            console.warn('No se pudo registrar el service worker', err);
        });
    });
}

// ===== Módulos que se descargan bajo demanda =====
// El informe exportado (export.js) solo hace falta al exportar. Se pide en cuanto hay un
// resultado en pantalla, para que el clic lo encuentre ya cargado.
let _exportModule = null;
function loadExport() {
    if (!_exportModule) {
        _exportModule = import('./export.js').catch((err) => {
            _exportModule = null;
            throw err;
        });
    }
    return _exportModule;
}

/**
 * Un trozo que no se puede descargar suele ser una pestaña abierta de una versión
 * anterior tras un despliegue: el servidor ya no lo tiene. Se recarga la página UNA vez
 * para pasar a la versión nueva; si vuelve a fallar, no se insiste (sería un bucle).
 */
function reloadOnce(err) {
    console.error('No se pudo cargar un módulo de la aplicación', err);
    try {
        if (sessionStorage.getItem('esc_chunk_reload')) return;
        sessionStorage.setItem('esc_chunk_reload', '1');
    } catch {
        return;
    }
    location.reload();
}

/** Lanza el análisis y, con el resultado en pantalla, precarga el informe exportable. */
function analyzeDomain(domain, dkimSelectors) {
    return runAnalysis(domain, dkimSelectors).then(() => {
        if (state.currentResult) loadExport().catch(() => { /* se reintenta al exportar */ });
    });
}

/**
 * Abre por adelantado la conexión con el resolver DoH elegido: el handshake TLS de la
 * primera consulta deja de estar en la ruta crítica del análisis. Se hace al primer foco
 * del buscador (alguien va a analizar), no al cargar la página, y una sola vez por
 * origen. `crossorigin` porque las consultas DoH son fetch CORS sin credenciales.
 */
const _preconnected = new Set();
function preconnectResolver() {
    const origin = primaryResolverOrigin();
    if (!origin || _preconnected.has(origin)) return;
    _preconnected.add(origin);
    const link = document.createElement('link');
    link.rel = 'preconnect';
    link.href = origin;
    link.crossOrigin = 'anonymous';
    document.head.appendChild(link);
}

/**
 * Vuelve a traducir la página (y el resultado que se esté viendo) al idioma activo.
 * Se llama al cambiar de idioma y cuando termina de descargarse el diccionario elegido.
 */
function refreshLanguage() {
    translateDOM();
    if (state.currentResult && state.currentDomain) {
        renderResults(state.currentDomain, state.currentResult);
    }
}

// El inglés y el alemán viajan aparte del resto de la app: si el usuario los eligió, su
// diccionario se pide YA, mientras se termina de cargar la página. Hasta que llega, la
// interfaz se ve en español (getLanguage) y al llegar se vuelve a traducir.
if (typeof localStorage !== 'undefined' && getStoredLanguage() !== getLanguage()) {
    ensureLanguage(getStoredLanguage()).then((ok) => {
        if (ok) refreshLanguage();
    });
}

/**
 * Muestra u oculta las herramientas avanzadas según los ajustes. Se usa el atributo
 * `hidden` y no la clase `.hidden` para no pelearse con los colapsables, que ya usan
 * la clase para su propio abrir/cerrar.
 */
function applyToolVisibility() {
    const settings = getSettings();
    for (const tool of ADVANCED_TOOLS) {
        const visible = !!settings[tool.setting];
        for (const id of tool.elements) {
            const el = document.getElementById(id);
            if (el) el.hidden = !visible;
        }
    }
}

/**
 * Cablea la página: traduce el DOM, aplica los ajustes y registra todos los listeners
 * (formulario, idioma, modales, ajustes, exportación). En el navegador se llama una sola
 * vez, en DOMContentLoaded (al final del fichero).
 *
 * Devuelve un dispose() que retira todos esos listeners, también los que cuelgan de
 * `document`, que sobreviven a un re-montaje del DOM. Lo usa el test de integración, que
 * monta la página una vez por test y no puede dejar cableadas las instancias del módulo
 * de los tests anteriores.
 * @returns {() => void}
 */
const THEME_STORAGE_KEY = 'esc_theme';

function getPreferredTheme() {
    try {
        const stored = localStorage.getItem(THEME_STORAGE_KEY);
        if (stored === 'light' || stored === 'dark') return stored;
    } catch {
        /* localStorage no disponible */
    }
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)')?.matches) {
        return 'light';
    }
    return 'dark';
}

function applyTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    if (typeof document !== 'undefined' && document.documentElement) {
        document.documentElement.dataset.theme = next;
        const meta = document.querySelector('meta[name="theme-color"]');
        if (meta) meta.setAttribute('content', next === 'light' ? '#f8fafc' : '#0f172a');
        const btn = document.getElementById('theme-toggle-btn');
        if (btn) btn.setAttribute('aria-pressed', String(next === 'light'));
    }
}

export function init() {
    // Todos los listeners llevan esta señal: abortarla es el dispose() que se devuelve.
    const controller = new AbortController();
    const opts = { signal: controller.signal };

    applyTheme(getPreferredTheme());
    const themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
        themeBtn.addEventListener('click', () => {
            const current = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
            const next = current === 'light' ? 'dark' : 'light';
            try { localStorage.setItem(THEME_STORAGE_KEY, next); } catch { /* ignore */ }
            applyTheme(next);
        }, opts);
    }

    // Initialize i18n
    translateDOM();
    applyToolVisibility();

    // URL Params parsing
    const urlParams = new URLSearchParams(window.location.search);
    const domainParam = urlParams.get('domain');

    const form = document.getElementById('search-form');
    const input = document.getElementById('domain-input');
    if (input) input.addEventListener('focus', preconnectResolver, opts);
    const dkimInput = document.getElementById('dkim-input');

    // Language Selector UI Logic
    const langBtn = document.getElementById('lang-btn');
    const langSelector = document.getElementById('lang-selector');
    const langDropdown = document.getElementById('lang-dropdown');
    
    if (langBtn && langDropdown) {
        langBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            langSelector.classList.toggle('open');
            langDropdown.classList.toggle('hidden');
            const isOpen = langSelector.classList.contains('open');
            langBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
        }, opts);
        
        // Si se pulsan dos idiomas seguidos, gana el último aunque su diccionario llegue antes.
        let langRequest = 0;
        document.querySelectorAll('.lang-dropdown__item').forEach(item => {
            item.addEventListener('click', async (e) => {
                e.stopPropagation();
                const newLang = item.getAttribute('data-lang');
                langSelector.classList.remove('open');
                langDropdown.classList.add('hidden');
                langBtn.setAttribute('aria-expanded', 'false');

                // El diccionario primero y la elección después: guardar antes un idioma
                // sin diccionario dejaría la interfaz a medio traducir. Si no se puede
                // descargar, se queda el idioma actual.
                const request = ++langRequest;
                const ok = await ensureLanguage(newLang);
                if (!ok || request !== langRequest) return;
                setLanguage(newLang);
                refreshLanguage();
            }, opts);
        });
        
        document.addEventListener('click', () => {
            if (langSelector) langSelector.classList.remove('open');
            if (langDropdown) langDropdown.classList.add('hidden');
            if (langBtn) langBtn.setAttribute('aria-expanded', 'false');
        }, opts);
    }

    // ===== Accesibilidad de modales: apertura/cierre con restauración de foco, Escape y trampa de foco =====
    const openModal = (modal, focusEl, triggerEl) => {
        if (!modal) return;
        modal._returnFocus = triggerEl || document.activeElement;
        modal.classList.remove('hidden');
        (focusEl || modal.querySelector('.modal__close'))?.focus?.();
    };
    const closeModal = (modal) => {
        if (!modal) return;
        modal.classList.add('hidden');
        const prev = modal._returnFocus;
        modal._returnFocus = null;
        prev?.focus?.();
    };

    const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([readonly]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    document.addEventListener('keydown', (e) => {
        const modal = document.querySelector('.modal:not(.hidden)');
        if (!modal) return;
        if (e.key === 'Escape') {
            closeModal(modal);
            return;
        }
        if (e.key === 'Tab') {
            // Cicla el foco dentro del modal (no se escapa a la página de fondo).
            const items = [...modal.querySelectorAll(FOCUSABLE)].filter(el => el.offsetParent !== null);
            if (!items.length) return;
            const first = items[0];
            const last = items[items.length - 1];
            if (e.shiftKey && document.activeElement === first) {
                e.preventDefault();
                last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
                e.preventDefault();
                first.focus();
            }
        }
    }, opts);

    // Modales que solo se abren y se cierran: "¿Cómo se calcula la nota?" (el contenido lo
    // pinta renderResults) y la nota de privacidad del pie. Escape y la trampa de foco son
    // los genéricos de arriba.
    for (const id of ['score-method', 'privacy']) {
        const openBtn = document.getElementById(`${id}-btn`);
        const modal = document.getElementById(`${id}-modal`);
        if (!openBtn || !modal) continue;
        const closeBtn = document.getElementById(`${id}-close`);
        const close = () => closeModal(modal);
        openBtn.addEventListener('click', () => openModal(modal, closeBtn, openBtn), opts);
        closeBtn?.addEventListener('click', close, opts);
        document.getElementById(`${id}-overlay`)?.addEventListener('click', close, opts);
    }

    // DKIM UI Logic
    const dkimToggleBtn = document.getElementById('dkim-toggle-btn');
    const dkimCollapsible = document.getElementById('dkim-collapsible');
    const dkimInfoBtn = document.getElementById('dkim-info-btn');
    const dkimInfoModal = document.getElementById('dkim-info-modal');
    const dkimInfoClose = document.getElementById('dkim-info-close');
    const dkimInfoOverlay = document.getElementById('dkim-info-overlay');

    if (dkimToggleBtn) {
        dkimToggleBtn.addEventListener('click', () => {
            dkimCollapsible.classList.toggle('hidden');
            if (!dkimCollapsible.classList.contains('hidden')) {
                if (dkimInput) dkimInput.focus();
            }
        }, opts);
    }

    const closeDkimModal = () => closeModal(dkimInfoModal);
    if (dkimInfoBtn) {
        dkimInfoBtn.addEventListener('click', () => openModal(dkimInfoModal, dkimInfoClose, dkimInfoBtn), opts);
        if (dkimInfoClose) dkimInfoClose.addEventListener('click', closeDkimModal, opts);
        if (dkimInfoOverlay) dkimInfoOverlay.addEventListener('click', closeDkimModal, opts);
    }

    if (domainParam) {
        input.value = domainParam;
        const dkimParam = parseDkimSelectors(urlParams.get('dkim'));
        if (dkimInput && dkimParam.length) dkimInput.value = dkimParam.join(', ');
        analyzeDomain(domainParam, dkimParam.length ? dkimParam : null);
    }

    form.addEventListener('submit', e => {
        e.preventDefault();
        const domain = normalizeDomain(input.value);
        input.value = domain;
        // Acepta varios selectores separados por coma y descarta los que no tienen
        // forma de etiqueta DNS válida.
        const dkimSelectors = dkimInput ? parseDkimSelectors(dkimInput.value) : [];

        // Update URL to allow deep-linking. URLSearchParams escapa los valores: sin
        // ello un selector o dominio con '&' o '#' rompería el enlace.
        try {
            if (history.pushState) {
                const params = new URLSearchParams({ domain });
                if (dkimSelectors.length) params.set('dkim', dkimSelectors.join(','));
                const newurl = `${window.location.protocol}//${window.location.host}${window.location.pathname}?${params.toString()}`;
                window.history.pushState({path:newurl}, '', newurl);
            }
        } catch (err) {
            console.warn('history.pushState failed, usually because of file:// protocol', err);
        }

        if (domain) analyzeDomain(domain, dkimSelectors.length ? dkimSelectors : null);
    }, opts);

    document.querySelectorAll('.search-hint').forEach(hint => {
        hint.addEventListener('click', () => {
            input.value = hint.dataset.domain;
            form.dispatchEvent(new Event('submit'));
        }, opts);
    });

    const resetToHome = ({ pushUrl = false } = {}) => {
        cancelAnalysis();
        state.currentDomain = null;
        state.currentResult = null;
        showSection(null);
        if (input) input.value = '';
        if (dkimInput) dkimInput.value = '';
        if (pushUrl && window.location.search) {
            try {
                if (history.pushState) {
                    const cleanUrl = `${window.location.protocol}//${window.location.host}${window.location.pathname}`;
                    window.history.pushState({ path: cleanUrl }, '', cleanUrl);
                }
            } catch (err) {
                console.warn('history.pushState failed', err);
            }
        }
    };

    // Navegación del historial del navegador (Atrás / Adelante).
    window.addEventListener('popstate', () => {
        const params = new URLSearchParams(window.location.search);
        const dom = normalizeDomain(params.get('domain') || '');
        const dkimList = parseDkimSelectors(params.get('dkim'));
        if (!dom) {
            resetToHome({ pushUrl: false });
            return;
        }
        if (input) input.value = dom;
        if (dkimInput) dkimInput.value = dkimList.join(', ');
        analyzeDomain(dom, dkimList.length ? dkimList : null);
    }, opts);

    document.getElementById('new-scan-btn').addEventListener('click', () => {
        resetToHome({ pushUrl: true });
        input?.focus();
        window.scrollTo?.({ top: 0, behavior: 'smooth' });
    }, opts);

    const copyLinkBtn = document.getElementById('copy-link-btn');
    if (copyLinkBtn) {
        copyLinkBtn.addEventListener('click', () => {
            if (!state.currentDomain) return;
            const dkimSelectors = dkimInput ? parseDkimSelectors(dkimInput.value) : [];
            const params = new URLSearchParams({ domain: state.currentDomain });
            if (dkimSelectors.length) params.set('dkim', dkimSelectors.join(','));
            const shareUrl = `${window.location.protocol}//${window.location.host}${window.location.pathname}?${params.toString()}`;
            if (navigator.clipboard?.writeText) {
                navigator.clipboard.writeText(shareUrl).catch(() => {});
            }
            const t = translations[getLanguage()];
            const labelEl = copyLinkBtn.querySelector('span[data-i18n]') || copyLinkBtn;
            const prev = labelEl.textContent;
            labelEl.textContent = (t && t.copied_btn) || '✓';
            setTimeout(() => {
                labelEl.textContent = (t && t.copy_link_btn) || prev;
            }, 1400);
        }, opts);
    }

    // Google Docs escribe en el portapapeles en el mismo clic (Safari no deja hacerlo
    // después de una espera), con el informe como promesa. Word y PDF pueden esperar a
    // que el módulo del informe termine de descargarse.
    const notifyPendingExport = () => {
        const note = document.getElementById('export-pending-note');
        if (!note) return;
        note.hidden = !state.pendingBackground;
    };

    const googleBtn = document.getElementById('export-google-btn');
    if (googleBtn) {
        googleBtn.addEventListener('click', () => {
            if (!state.currentDomain || !state.currentResult) return;
            notifyPendingExport();
            const report = loadExport().then(m => m.generateReportHTML());
            report.catch(reloadOnce);
            copyReportToDocs(report, state.currentDomain);
        }, opts);
    }
    const exportWith = (name) => () => {
        notifyPendingExport();
        return loadExport().then(m => m[name]()).catch(reloadOnce);
    };

    const fileBtn = document.getElementById('export-file-btn');
    if (fileBtn) fileBtn.addEventListener('click', exportWith('exportToFile'), opts);

    const pdfBtn = document.getElementById('export-pdf-btn');
    if (pdfBtn) pdfBtn.addEventListener('click', exportWith('exportToPDF'), opts);

    const mdBtn = document.getElementById('export-md-btn');
    if (mdBtn) mdBtn.addEventListener('click', exportWith('exportToMarkdown'), opts);

    const jsonBtn = document.getElementById('export-json-btn');
    if (jsonBtn) jsonBtn.addEventListener('click', exportWith('exportToJSON'), opts);

    // Acciones delegadas dentro de resultados: auditar subdominio/lookalike, copiar
    // registros DNS y saltar desde un hallazgo del scorecard al panel correspondiente.
    const activatePanelScroll = (panelId) => {
        const target = panelId && document.getElementById(panelId);
        if (!target) return;
        target.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
        target.classList.remove('panel--highlight');
        void target.offsetWidth;
        target.classList.add('panel--highlight');
        setTimeout(() => target.classList.remove('panel--highlight'), 1400);
    };

    document.addEventListener('click', (e) => {
        const auditBtn = e.target.closest('[data-audit-domain]');
        if (auditBtn) {
            const dom = normalizeDomain(auditBtn.getAttribute('data-audit-domain'));
            if (dom && input) {
                input.value = dom;
                form.dispatchEvent(new Event('submit'));
                window.scrollTo?.({ top: 0, behavior: 'smooth' });
            }
            return;
        }
        const filterBtn = e.target.closest('[data-finding-filter]');
        if (filterBtn) {
            const filter = filterBtn.getAttribute('data-finding-filter') || 'all';
            const group = filterBtn.closest('.findings-filter');
            if (group) {
                for (const b of group.querySelectorAll('[data-finding-filter]')) {
                    const active = b === filterBtn;
                    b.classList.toggle('is-active', active);
                    b.setAttribute('aria-pressed', String(active));
                }
            }
            for (const item of document.querySelectorAll('#score-findings .finding-item')) {
                const st = item.getAttribute('data-finding-status');
                item.hidden = filter !== 'all' && st !== filter;
            }
            return;
        }
        const copyBtn = e.target.closest('[data-copy-target], [data-copy-dkim], [data-copy-remediation]');
        if (copyBtn && (state.currentResult || copyBtn.hasAttribute('data-copy-remediation'))) {
            const target = copyBtn.getAttribute('data-copy-target');
            let text = '';
            if (copyBtn.hasAttribute('data-copy-remediation')) {
                text = copyBtn.closest('.remediation-card')?.querySelector('.remediation-card__code')?.textContent || '';
            }
            else if (target === 'spf') text = state.currentResult.spfRaw || '';
            else if (target === 'dmarc') text = state.currentResult.dmarcRaw || '';
            else if (copyBtn.hasAttribute('data-copy-dkim')) {
                const idx = Number(copyBtn.getAttribute('data-copy-dkim'));
                text = state.currentResult.dkimRecords?.records?.[idx]?.record || '';
            }
            if (text && navigator.clipboard?.writeText) {
                navigator.clipboard.writeText(text).catch(() => {});
            }
            const t = translations[getLanguage()];
            const orig = copyBtn.textContent;
            copyBtn.textContent = (t && t.copied_btn) || '✓';
            setTimeout(() => { copyBtn.textContent = (t && t.copy_btn) || orig; }, 1400);
            return;
        }
        const jumpEl = e.target.closest('[data-scroll-panel]');
        if (jumpEl) {
            activatePanelScroll(jumpEl.getAttribute('data-scroll-panel'));
        }
    }, opts);

    document.addEventListener('keydown', (e) => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        const jumpEl = e.target.closest('[data-scroll-panel]');
        if (!jumpEl) return;
        e.preventDefault();
        activatePanelScroll(jumpEl.getAttribute('data-scroll-panel'));
    }, opts);

    // Visor de informes agregados DMARC (RUA): colapsado, es una herramienta aparte
    // del análisis DNS y no todo el mundo tiene un informe a mano.
    const ruaToggle = document.getElementById('rua-toggle');
    const ruaBody = document.getElementById('rua-body');
    if (ruaToggle && ruaBody) {
        ruaToggle.addEventListener('click', () => {
            const expanded = ruaToggle.getAttribute('aria-expanded') === 'true';
            ruaToggle.setAttribute('aria-expanded', String(!expanded));
            ruaBody.hidden = expanded;
        }, opts);
        initDmarcReportPanel(opts);
    }

    // ===== Panel de ajustes =====
    // Resolver DoH, proxy CORS (opt-in) y firmas de awareness. Todo se guarda en
    // localStorage y lo lee api.js en la siguiente consulta.
    const settingsModal = document.getElementById('settings-modal');
    if (settingsModal) {
        const openBtn = document.getElementById('settings-btn');
        const closeBtn = document.getElementById('settings-close');
        const overlay = document.getElementById('settings-overlay');
        const form = document.getElementById('settings-form');
        const resolverSel = document.getElementById('settings-resolver');
        const customGroup = document.getElementById('settings-custom-group');
        const customUrl = document.getElementById('settings-custom-url');
        const corsProxy = document.getElementById('settings-cors-proxy');
        const contactHosts = document.getElementById('settings-contact-hosts');
        const loadBimi = document.getElementById('settings-load-bimi');
        const lookupEntra = document.getElementById('settings-entra');
        const lookupIdentity = document.getElementById('settings-identity');
        const fingerprintsUrl = document.getElementById('settings-fingerprints-url');
        const toolInputs = {
            showDmarcReportViewer: document.getElementById('settings-tool-rua'),
            showDkimSelector: document.getElementById('settings-tool-dkim'),
            showHeaderAnalyzer: document.getElementById('settings-tool-headers'),
            showRemediationPlan: document.getElementById('settings-tool-remediation')
        };
        const statusEl = document.getElementById('settings-status');
        const refreshBtn = document.getElementById('settings-refresh');

        const say = (key, replacements = {}) => {
            const t = translations[getLanguage()];
            let text = t[key] || '';
            for (const [k, v] of Object.entries(replacements)) text = text.split(k).join(v);
            statusEl.textContent = text;
        };
        const syncCustomVisibility = () => {
            customGroup.classList.toggle('hidden', resolverSel.value !== 'custom');
        };
        const loadIntoForm = () => {
            const s = getSettings();
            resolverSel.value = s.resolver;
            customUrl.value = s.customResolverUrl;
            corsProxy.checked = s.allowCorsProxy;
            if (contactHosts) contactHosts.checked = !!s.contactAuditedHosts;
            if (loadBimi) loadBimi.checked = !!s.loadBimiLogos;
            if (lookupEntra) lookupEntra.checked = !!s.lookupEntraTenant;
            if (lookupIdentity) lookupIdentity.checked = !!s.lookupIdentityRealm;
            fingerprintsUrl.value = s.fingerprintsUrl;
            for (const [key, input] of Object.entries(toolInputs)) {
                if (input) input.checked = !!s[key];
            }
            statusEl.textContent = '';
            syncCustomVisibility();
        };
        const close = () => closeModal(settingsModal);

        openBtn.addEventListener('click', () => {
            loadIntoForm();
            openModal(settingsModal, resolverSel, openBtn);
        }, opts);
        const toolsHintBtn = document.getElementById('open-tools-settings-btn');
        if (toolsHintBtn) {
            toolsHintBtn.addEventListener('click', () => {
                loadIntoForm();
                openModal(settingsModal, resolverSel, toolsHintBtn);
            }, opts);
        }
        closeBtn.addEventListener('click', close, opts);
        overlay.addEventListener('click', close, opts);
        resolverSel.addEventListener('change', syncCustomVisibility, opts);

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            saveSettings({
                resolver: resolverSel.value,
                customResolverUrl: customUrl.value.trim(),
                allowCorsProxy: corsProxy.checked,
                contactAuditedHosts: !!contactHosts?.checked,
                loadBimiLogos: !!loadBimi?.checked,
                lookupEntraTenant: !!lookupEntra?.checked,
                lookupIdentityRealm: !!lookupIdentity?.checked,
                fingerprintsUrl: fingerprintsUrl.value.trim(),
                showDmarcReportViewer: !!toolInputs.showDmarcReportViewer?.checked,
                showDkimSelector: !!toolInputs.showDkimSelector?.checked,
                showHeaderAnalyzer: !!toolInputs.showHeaderAnalyzer?.checked,
                showRemediationPlan: !!toolInputs.showRemediationPlan?.checked
            });
            // Las herramientas aparecen o desaparecen al instante: sin recargar.
            applyToolVisibility();
            // Cambiar ajustes o forzar refresco invalida lo cacheado (DNS, CT y RDAP).
            clearDnsCache();
            clearCtCache();
            clearRdapCache();
            say('settings_saved');
            const url = fingerprintsUrl.value.trim();
            if (url) {
                try {
                    const { loadFingerprintsFromUrl } = await import('./awarenessDetector.js');
                    await loadFingerprintsFromUrl(url);
                    say('settings_fingerprints_ok');
                } catch (err) {
                    say('settings_fingerprints_err', { '{error}': err.message });
                }
            }
        }, opts);

        refreshBtn.addEventListener('click', () => {
            clearDnsCache();
            clearCtCache();
            clearRdapCache();
            if (state.currentDomain) {
                say('settings_refresh_done');
                close();
                const selectors = dkimInput ? parseDkimSelectors(dkimInput.value) : [];
                analyzeDomain(state.currentDomain, selectors.length ? selectors : null);
            } else {
                say('settings_refresh_empty');
            }
        }, opts);
    }

    // Desglose de la puntuación: DESPLEGADO por defecto. La nota sola no dice nada
    // accionable; el desglose por categorías es lo que se lleva a la conversación, así
    // que la flecha sirve para esconderlo, no para descubrirlo.
    const breakdownToggle = document.getElementById('score-breakdown-toggle');
    const breakdownBody = document.getElementById('score-breakdown-body');
    if (breakdownToggle && breakdownBody) {
        // La etiqueta se cambia moviendo el `data-i18n`, no solo el texto: así un cambio
        // de idioma (translateDOM) la vuelve a traducir en el estado en el que esté, en
        // vez de restaurar la cadena del HTML original.
        const label = breakdownToggle.querySelector('[data-i18n]');
        breakdownToggle.addEventListener('click', () => {
            const expanded = breakdownToggle.getAttribute('aria-expanded') === 'true';
            breakdownToggle.setAttribute('aria-expanded', String(!expanded));
            breakdownBody.hidden = expanded;
            if (label) {
                const key = expanded ? 'score_breakdown_toggle' : 'score_breakdown_hide';
                label.setAttribute('data-i18n', key);
                label.textContent = translations[getLanguage()][key];
            }
        }, opts);
    }

    // Analizador de cabeceras de correo (panel de Awareness) — se vincula una sola vez.
    const headerBtn = document.getElementById('awareness-header-btn');
    if (headerBtn) headerBtn.addEventListener('click', analyzeHeaders, opts);

    // La herramienta de cabeceras es un complemento opcional (solo aplica si tienes una
    // muestra de correo en la mano), así que va colapsada y se despliega bajo demanda.
    const headerToggle = document.getElementById('awareness-header-toggle');
    const headerBody = document.getElementById('awareness-header-body');
    if (headerToggle && headerBody) {
        headerToggle.addEventListener('click', () => {
            const expanded = headerToggle.getAttribute('aria-expanded') === 'true';
            headerToggle.setAttribute('aria-expanded', String(!expanded));
            headerBody.hidden = expanded;
        }, opts);
    }

    document.getElementById('error-retry').addEventListener('click', () => {
        const domain = input.value.trim().toLowerCase();
        const dkimSelectors = dkimInput ? parseDkimSelectors(dkimInput.value) : [];
        if (domain) analyzeDomain(domain, dkimSelectors.length ? dkimSelectors : null);
    }, opts);

    document.getElementById('add-kb-close').addEventListener('click', closeKbModal, opts);
    document.getElementById('add-kb-overlay').addEventListener('click', closeKbModal, opts);
    
    document.getElementById('add-kb-form').addEventListener('submit', (e) => {
        e.preventDefault();
        const pattern = document.getElementById('kb-domain').value.trim();
        const name = document.getElementById('kb-name').value.trim();
        const selectEl = document.getElementById('kb-category');
        const category = selectEl.value;
        // selectedIndex es -1 si el valor no corresponde a ninguna opción: leer
        // options[-1].text reventaba el guardado entero.
        const selected = selectEl.options[selectEl.selectedIndex];
        const cat_label = selected ? selected.text : category;

        if (!pattern || !name || !category) return;

        // El diccionario tiene una lista por señal: un MX identificado no debe acabar
        // en la de includes SPF, que es la que se consulta para otra cosa.
        const list = document.getElementById('add-kb-modal').dataset.kbList === 'mx' ? 'mx' : 'spf';
        const newEntry = list === 'mx'
            ? { pattern, name, type: category }        // KB.mx usa `type` (provider/seg/ices)
            : { pattern, name, category, cat_label };  // KB.spf usa `category` + etiqueta
        if (list === 'mx') KB.mx.unshift(newEntry);
        else KB.spf.push(newEntry);

        const storageKey = `custom_kb_${list}`;
        let customKB = [];
        try {
            const existing = localStorage.getItem(storageKey);
            if (existing) customKB = JSON.parse(existing);
        } catch (err) {
            /* localStorage corrupto o no disponible: se parte de una lista vacía */
        }
        customKB.push(newEntry);
        localStorage.setItem(storageKey, JSON.stringify(customKB));

        closeKbModal();
        
        if (state.currentDomain) {
            const selectors = dkimInput ? parseDkimSelectors(dkimInput.value) : [];
            analyzeDomain(state.currentDomain, selectors.length ? selectors : null);
        }
    }, opts);

    // Desmontar también cancela el análisis en curso: si no, su cola DNS seguiría viva
    // (y pintando) en una página que ya no existe.
    return () => {
        controller.abort();
        cancelAnalysis();
    };
}

document.addEventListener('DOMContentLoaded', () => init());
