// ui/mailSubdomainsPanel.js
// Panel de subdominios con correo, sacados de Certificate Transparency. Informa, no puntúa.
//
// Estados de `data`:
//   undefined — la búsqueda sigue en marcha
//   null      — la búsqueda falló
//   objeto    — { ctNames, checked, found: [{ name, sends, receives, policy, inherited,
//               spoofable }], unresolved }
//
// Los nombres vienen de certificados públicos y del DNS: todo pasa por html``, que escapa.
import { html, raw, breakableHost } from '../utils.js';
import { translations } from '../i18n.js';
import { getLanguage } from '../lang.js';
import { countText } from '../viewmodel.js';

const fill = (text, values) => Object.entries(values)
    .reduce((acc, [k, v]) => acc.split(`{${k}}`).join(String(v)), String(text || ''));

const AUDIT_ICON_SVG = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>';

export function renderMailSubdomains(data) {
    const body = document.getElementById('mailsub-body');
    const badge = document.getElementById('mailsub-badge');
    if (!body) return;
    const t = translations[getLanguage()];

    if (data === undefined || data === null) {
        if (badge) { badge.textContent = data === undefined ? '...' : '—'; badge.className = 'panel__badge'; }
        body.innerHTML = html`<p class="no-data">${data === undefined ? t.mailsub_scanning : t.mailsub_failed}</p>`;
        return;
    }

    // Sin nombres de los logs CT no se ha comprobado nada: la insignia no puede decir
    // "sin suplantables", que se leería como una respuesta.
    if (!data.ctNames) {
        if (badge) { badge.textContent = '—'; badge.className = 'panel__badge'; }
        body.innerHTML = html`<p class="no-data">${t.mailsub_no_ct}</p>`;
        return;
    }

    const spoofable = data.found.filter(f => f.spoofable === true && (f.sends || f.receives)).length;
    const dangling = data.found.filter(f => f.danglingCname === true).length;
    if (badge) {
        if (dangling > 0) {
            badge.textContent = countText(t, 'mailsub_badge_takeover', dangling);
            badge.className = 'panel__badge panel__badge--danger';
        } else {
            badge.textContent = spoofable > 0 ? countText(t, 'mailsub_badge_spoofable', spoofable) : t.mailsub_badge_ok;
            badge.className = `panel__badge${spoofable > 0 ? ' panel__badge--warning' : ''}`;
        }
    }
    const intro = html`<p class="lookalike-intro">${fill(t.mailsub_intro, { names: data.ctNames, checked: data.checked })}</p>`;
    const unresolved = data.unresolved > 0
        ? html`<p class="lookalike-note">${countText(t, 'mailsub_unresolved', data.unresolved)}</p>`
        : raw('');
    if (!data.found.length) {
        body.innerHTML = html`${intro}<p class="no-data">${t.mailsub_none}</p>${unresolved}`;
        return;
    }

    const rows = data.found.map((f) => {
        const mail = [f.sends ? t.mailsub_sends : null, f.receives ? t.mailsub_receives : null].filter(Boolean).join(' · ') || '—';
        const spfParts = [...(f.spfServices || []), f.spfQualifier || null].filter(Boolean);
        const spfDetail = spfParts.length > 0
            ? html`<div class="mailsub-spf-detail">SPF: ${spfParts.join(' · ')}</div>`
            : raw('');
        const cnameDetail = f.cname
            ? html`<div class="mailsub-cname-detail">CNAME → ${breakableHost(f.cname)}${f.takeoverProvider ? ` (${f.takeoverProvider})` : ''}</div>`
            : raw('');
        const policy = f.policy === 'unknown' ? '—' : f.policy;
        const hasMail = Boolean(f.sends || f.receives);
        const status = !hasMail
            ? raw('')
            : f.spoofable === null
                ? html`<span class="tag tag--unknown lookalike-kind">${t.mailsub_unknown}</span>`
                : f.spoofable
                    ? html`<span class="tag tag--warning lookalike-kind">${t.mailsub_spoofable}</span>`
                    : html`<span class="tag tag--provider lookalike-kind">${t.mailsub_protected}</span>`;
        const takeoverTag = f.danglingCname
            ? html`${hasMail ? ' ' : ''}<span class="tag tag--danger lookalike-kind mailsub-takeover-tag">${f.takeoverProvider ? fill(t.mailsub_takeover_provider, { provider: f.takeoverProvider }) : t.mailsub_dangling_cname}</span>`
            : f.takeoverState === 'wildcard_saas'
                ? html`${hasMail ? ' ' : ''}<span class="tag tag--unknown lookalike-kind mailsub-takeover-tag" title="${t.mailsub_wildcard_saas_hint || ''}">${fill(t.mailsub_wildcard_saas, { provider: f.takeoverProvider || 'SaaS' })}</span>`
                : raw('');
        const auditLabel = fill(t.audit_domain_title, { domain: f.name });
        return html`<tr>
            <td class="lookalike-domain">${breakableHost(f.name)}<button type="button" class="audit-inline-btn" data-audit-domain="${f.name}" title="${auditLabel}" aria-label="${auditLabel}">${raw(AUDIT_ICON_SVG)}</button></td>
            <td data-label="${t.mailsub_col_mail}"><div>${mail}</div>${spfDetail}${cnameDetail}</td>
            <td class="lookalike-mx" data-label="${t.mailsub_col_policy}">${policy}${f.inherited ? html` <span class="lookalike-note">(${t.mailsub_inherited})</span>` : raw('')}</td>
            <td data-label="${t.mailsub_col_status}">${status}${takeoverTag}</td>
        </tr>`;
    });

    body.innerHTML = html`${intro}
        <div class="lookalike-table-wrap">
            <table class="lookalike-table lookalike-table--cards">
                <thead><tr>
                    <th>${t.mailsub_col_name}</th>
                    <th>${t.mailsub_col_mail}</th>
                    <th>${t.mailsub_col_policy}</th>
                    <th>${t.mailsub_col_status}</th>
                </tr></thead>
                <tbody>${rows}</tbody>
            </table>
        </div>
        ${unresolved}`;
}
