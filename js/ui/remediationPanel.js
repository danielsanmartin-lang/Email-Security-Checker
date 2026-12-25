// ui/remediationPanel.js
// Panel en vivo de Plan de remediación: muestra en la propia interfaz web los registros
// DNS y el fichero MTA-STS propuestos por remediation.js, listos para copiar.
import { html, raw, breakableHost } from '../utils.js';
import { translations } from '../i18n.js';
import { getLanguage } from '../lang.js';
import { buildRemediation } from '../remediation.js';
import { countText } from '../viewmodel.js';

function formatNote(note, t) {
    const template = t[note.key] || note.key;
    return Object.entries(note.vars || {})
        .reduce((acc, [k, v]) => acc.split(`{${k}}`).join(String(v)), String(template));
}

export function renderRemediationPanel(result, domain = '') {
    const body = document.getElementById('remediation-body');
    const badge = document.getElementById('remediation-badge');
    if (!body) return;

    const t = translations[getLanguage()];
    const cleanDomain = String(domain || (result && result.domain) || '').toLowerCase();
    const list = result && cleanDomain ? buildRemediation(result, cleanDomain) : [];

    if (badge) {
        badge.textContent = list.length > 0
            ? countText(t, 'remediation_badge_count', list.length)
            : t.remediation_badge_ok;
        badge.className = `panel__badge${list.length > 0 ? ' panel__badge--warning' : ''}`;
    }

    if (!list.length) {
        body.innerHTML = html`<p class="no-data">${t.report_remediation_none}</p>`;
        return;
    }

    const items = list.map((r) => {
        const hostLabel = r.type === 'HTTPS'
            ? html`${(t.rem_file_label || '{url}').split('{url}')[0]}<code>${breakableHost(r.host)}</code>`
            : html`<code>${breakableHost(r.host)}</code>`;
        const notesHtml = (r.notes || []).length > 0
            ? html`<ul class="remediation-card__notes">${r.notes.map(n => html`<li>${formatNote(n, t)}</li>`)}</ul>`
            : raw('');
        return html`<div class="remediation-card" data-remediation-id="${r.id}">
            <div class="remediation-card__head">
                <div class="remediation-card__host">
                    <span class="tag tag--${r.type === 'HTTPS' ? 'ices' : 'unknown'}">${r.type}</span>
                    <span class="remediation-card__target">${hostLabel}</span>
                </div>
                <button type="button" class="copy-inline-btn" data-copy-remediation title="${t.copy_record_title}">${t.copy_btn}</button>
            </div>
            <pre class="panel__raw-record remediation-card__code">${r.value}</pre>
            ${notesHtml}
        </div>`;
    });

    body.innerHTML = html`<p class="lookalike-intro">${t.report_remediation_intro}</p>
        <div class="remediation-list">${items}</div>`;
}
