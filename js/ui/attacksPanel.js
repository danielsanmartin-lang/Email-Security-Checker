// ui/attacksPanel.js
// Panel "Posibles ataques a los que está expuesto": lo que encaja con la huella pública del dominio (reglas
// fijas de attacks.js, textos de viewmodel.js). Informa, no puntúa. Se repinta cuando
// llegan los dominios parecidos, que añaden o quitan el fraude desde un parecido.
import { html, raw } from '../utils.js';
import { translations } from '../i18n.js';
import { getLanguage, getLocale } from '../lang.js';
import { attacksView, countText } from '../viewmodel.js';

export function renderAttacksPanel(result, domain) {
    const body = document.getElementById('attacks-body');
    if (!body) return;
    const badge = document.getElementById('attacks-badge');
    const t = translations[getLanguage()];
    const view = attacksView(result, domain, t, getLocale());
    const high = view.items.filter(i => i.level === 'high').length;
    if (badge) {
        badge.textContent = high > 0 ? countText(t, 'attacks_badge_high', high) : t.attacks_badge_none;
        badge.className = `panel__badge${high > 0 ? ' panel__badge--danger' : view.items.length ? ' panel__badge--warning' : ''}`;
    }
    const list = view.items.length
        ? html`<ol class="attack-list">${view.items.map(it => html`<li class="attack-item attack-item--${raw(it.tone)}">
            <div class="attack-item__head">
                <span class="tag tag--${raw(it.tone)} attack-item__level">${it.levelText}</span>
                <strong class="attack-item__title">${it.title}</strong>
            </div>
            <p class="attack-item__text">${it.text}</p>
            <p class="attack-item__evidence"><span>${t.attacks_evidence}:</span> ${it.evidence.join(' · ')}</p>
        </li>`)}</ol>`
        : html`<p class="no-data">${t.attacks_none}</p>`;
    body.innerHTML = html`<p class="attacks-intro">${t.attacks_intro}</p>
        ${list}
        ${view.pending ? html`<p class="attacks-note">${t.attacks_pending_lookalikes}</p>` : raw('')}`;
}
