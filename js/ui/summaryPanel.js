// ui/summaryPanel.js
// Cabecera del resultado (dominio, metadatos RDAP y hora del escaneo) y las cuatro tarjetas resumen.
import { html, raw } from '../utils.js';
import { translations } from '../i18n.js';
import { getLanguage, getLocale } from '../lang.js';
import { displayProvider, dmarcPolicySummary, domainRdapView } from '../viewmodel.js';
import { detectDmarcTools } from '../techStack.js';

/**
 * Línea discreta de contexto RDAP del dominio principal bajo el titular de la cabecera:
 * año de registro / antigüedad y registrador (con insignia «Corporativo» si aplica).
 * Si el TLD no publica RDAP o aún no ha llegado, el contenedor queda oculto.
 */
export function renderDomainMeta(domain, result) {
    const el = document.getElementById('result-domain-meta');
    if (!el) return;
    const lang = getLanguage();
    const t = translations[lang];
    const view = domainRdapView(result && result.domainRdap, domain, t, getLocale(lang));
    if (!view) {
        el.innerHTML = '';
        el.hidden = true;
        return;
    }
    const parts = [];
    if (view.parentNote) parts.push(html`<span class="domain-meta__item domain-meta__item--muted">${view.parentNote}</span>`);
    if (view.registeredText) parts.push(html`<span class="domain-meta__item">${view.registeredText}</span>`);
    if (view.registrar) {
        const corp = view.corporate
            ? html` <span class="tag tag--provider domain-meta__corp" title="${t.rdap_corporate_hint}">${t.rdap_corporate_badge}</span>`
            : raw('');
        parts.push(html`<span class="domain-meta__item">${t.rdap_registrar_label}: <strong>${view.registrar}</strong>${corp}</span>`);
    }
    if (view.expiresText) parts.push(html`<span class="domain-meta__item domain-meta__item--muted">${view.expiresText}</span>`);
    el.innerHTML = html`${parts.map((p, i) => html`${raw(i ? '<span class="domain-meta__sep" aria-hidden="true">·</span>' : '')}${p}`)}`;
    el.hidden = false;
}

export function renderSummaryPanel(domain, result) {
    const lang = getLanguage();
    const t = translations[lang];
    document.getElementById('result-domain').textContent = domain;
    // Fecha real del escaneo (fijada en app.js), no la del render actual: cambiar de
    // idioma re-renderiza y no debe "mover" la hora del análisis.
    const scannedAt = result.scannedAt ? new Date(result.scannedAt) : new Date();
    document.getElementById('result-timestamp').textContent = scannedAt.toLocaleString(getLocale(lang));
    renderDomainMeta(domain, result);

    const providerDisplay = displayProvider(result, t);
    document.getElementById('summary-provider-value').textContent = providerDisplay;
    
    const secValue = document.getElementById('summary-security-value');
    // Marca las detecciones de confianza baja (<50%) como "(posible)" para no
    // afirmar en el resumen el uso de un producto que no está confirmado.
    const summaryName = (s) => (typeof s.score === 'number' && s.score < 0.5)
        ? `${s.name} (${t.label_possible})`
        : s.name;
    if (result.segList.length > 0) {
        secValue.textContent = result.segList.map(summaryName).join(', ');
    } else if (result.icesList.length > 0) {
        secValue.textContent = result.icesList.map(summaryName).join(', ');
    } else {
        secValue.textContent = t.no_evidence_dns;
    }

    const dmarcVal = document.getElementById('summary-dmarc-value');
    // La política EFECTIVA, con el matiz que la explica (modo prueba, herencia, valores no
    // válidos): un "Reject" en el resumen no puede ser un reject en prueba.
    const dmarcPolicyText = dmarcPolicySummary(result, t);

    dmarcVal.textContent = dmarcPolicyText;
    dmarcVal.className = 'summary-card__value';
    if (result.dmarcPolicyClass === 'reject') dmarcVal.classList.add('dmarc-policy--reject');
    else if (result.dmarcPolicyClass === 'quarantine') dmarcVal.classList.add('dmarc-policy--quarantine');
    else dmarcVal.classList.add('dmarc-policy--none');

    // Herramienta de gestión DMARC detectada en RUA/RUF (Valimail, Dmarcian, OnDMARC…)
    const dmarcToolEl = document.getElementById('summary-dmarc-tool');
    if (dmarcToolEl) {
        const tools = detectDmarcTools(result);
        if (tools.length > 0) {
            dmarcToolEl.textContent = `${t.summary_dmarc_tool_label}: ${tools.join(', ')}`;
            dmarcToolEl.hidden = false;
        } else {
            dmarcToolEl.textContent = '';
            dmarcToolEl.hidden = true;
        }
    }

    document.getElementById('summary-services-value').textContent = 
        result.spfServices.length > 0 ? `${result.spfServices.length} ${t.detected_plural}` : t.detected_none;
}
