// ui/techStackPanel.js
// Panel consolidado de Pila tecnológica detectada: agrupa por área de negocio lo visto
// en MX, SPF, TXT, DMARC RUA/RUF, TLS-RPT, SSO/IdP, NS y Awareness.
import { html, raw } from '../utils.js';
import { translations } from '../i18n.js';
import { getLanguage } from '../lang.js';
import { buildTechStack } from '../techStack.js';
import { countText } from '../viewmodel.js';

export function renderTechStackPanel(result) {
    const body = document.getElementById('techstack-body');
    const badge = document.getElementById('techstack-badge');
    if (!body) return;

    const t = translations[getLanguage()];
    const stack = buildTechStack(result);

    if (badge) {
        badge.textContent = stack.total > 0
            ? countText(t, 'techstack_badge_count', stack.total)
            : t.techstack_badge_none;
        badge.className = 'panel__badge';
    }

    if (!stack.groups.length) {
        body.innerHTML = html`<p class="no-data">${t.techstack_empty}</p>`;
        return;
    }

    const groupsHtml = stack.groups.map((group) => {
        const groupLabel = t[`techstack_group_${group.id}`] || group.id;
        const itemsHtml = group.items.map((item) => {
            const sources = item.sources.map(s => t[`techstack_src_${s}`] || s);
            const fipsTag = item.fips
                ? html` <span class="tag tag--ices techstack-item__flag" title="${t.mx_fips_hint}">FIPS</span>`
                : raw('');
            const possibleTag = item.possible
                ? html` <span class="techstack-item__possible">(${t.label_possible})</span>`
                : raw('');
            return html`<li class="techstack-item">
                <div class="techstack-item__name">${item.name}${fipsTag}${possibleTag}</div>
                <div class="techstack-item__sources">${sources.map(src => html`<span class="techstack-src">${src}</span>`)}</div>
            </li>`;
        });
        return html`<div class="techstack-group">
            <h4 class="techstack-group__title">${groupLabel}</h4>
            <ul class="techstack-list">${itemsHtml}</ul>
        </div>`;
    });

    body.innerHTML = html`<p class="lookalike-intro">${t.techstack_intro}</p>
        <div class="techstack-grid">${groupsHtml}</div>`;
}
