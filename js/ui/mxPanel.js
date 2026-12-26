// ui/mxPanel.js
// Panel de registros MX, proveedor identificado y capas de seguridad (SEG / ICES).
import { html, raw } from '../utils.js';
import { identifyMX } from '../analyzer.js';
import { translations } from '../i18n.js';
import { getLanguage } from '../lang.js';
import { displayInboundFilter, inboundFilterSource, displayMailHosting, mailHostingDetail, mailHostingPlatform, mailHostingEvidence, mailHostingNotes, entraTenantText, mxNetworkView, identityView, formatTtl } from '../viewmodel.js';

function renderMxIps(ips) {
    if (!ips.length) return raw('');
    const formatAsn = (ipInfo) => [ipInfo.asn ? `AS${ipInfo.asn}` : null, ipInfo.asName, ipInfo.country ? `(${ipInfo.country})` : null].filter(Boolean).join(' ');
    if (ips.length === 1) {
        const asnLabel = formatAsn(ips[0]);
        return html`<span class="mx-ip-chip">${ips[0].ip}${asnLabel ? ` · ${asnLabel}` : ''}</span>`;
    }
    const groups = new Map();
    const unprofiled = [];
    for (const ipInfo of ips) {
        const asnLabel = formatAsn(ipInfo);
        if (!asnLabel) {
            unprofiled.push(ipInfo.ip);
            continue;
        }
        if (!groups.has(asnLabel)) groups.set(asnLabel, []);
        groups.get(asnLabel).push(ipInfo.ip);
    }
    return html`${[...groups.entries()].map(([asnLabel, groupIps]) => groupIps.length === 1
        ? html`<span class="mx-ip-chip">${groupIps[0]} · ${asnLabel}</span>`
        : html`<span class="mx-asn-group">${groupIps.map(ip => html`<span class="mx-ip-chip">${ip}</span>`)}<span class="mx-asn-chip">${asnLabel}</span></span>`
    )}${unprofiled.map(ip => html`<span class="mx-ip-chip">${ip}</span>`)}`;
}

export function renderMxPanel(domain, result) {
    const lang = getLanguage();
    const t = translations[lang];
    const mxBody = document.getElementById('mx-body');
    const orgDomain = result.dmarcOrgDomain || null;
    const recordWord = result.mxRecords.length === 1 ? t.singular_record : t.plural_records;
    document.getElementById('mx-count').textContent = `${result.mxRecords.length} ${recordWord}`;
    
    if (result.mxRecords.length === 0) {
        mxBody.innerHTML = html`<p class="no-data">${t.no_mx_records}</p>`;
    } else {
        mxBody.innerHTML = html`${result.mxRecords.map(mx => {
            const id = identifyMX(mx.host, domain, orgDomain);
            const tagClass = id.type === 'provider' ? 'tag--provider'
                : id.type === 'seg' ? 'tag--seg'
                    : id.type === 'ices' ? 'tag--ices'
                        : id.type === 'verification' ? 'tag--verification'
                            : 'tag--unknown';
            const tagLabel = id.type === 'verification'
                ? (id.vendor ? `${id.vendor} · ${t.mx_verification_label}` : t.mx_verification_label)
                : id.name;
            const tagTitle = id.type === 'verification' ? html` title="${t.mx_verification_hint}"` : raw('');
            const fipsBadge = id.fips
                ? html`<span class="tag tag--ices mx-fips-badge" title="${t.mx_fips_hint}">FIPS</span>`
                : raw('');
            const classifyBtn = id.type === 'unknown' && id.external
                ? html`<button type="button" class="mx-kb-btn" data-kb-domain="${id.name}" data-kb-list="mx" title="${t.add_to_db_tooltip}" aria-label="${t.add_to_db_tooltip}: ${id.name}">${t.mx_classify_btn}</button>`
                : raw('');
            const net = mxNetworkView(mx.host, result);
            const ttlText = formatTtl(mx.ttl);
            const ttlBadge = ttlText
                ? html`<span class="ttl-badge" title="TTL: ${String(mx.ttl)} s">TTL ${ttlText}</span>`
                : raw('');
            const hasMeta = net.ips.length > 0 || net.cname || net.unresolved || net.hasPrivateIp;
            const metaHtml = hasMeta
                ? html`<div class="mx-record__meta">
                    ${renderMxIps(net.ips)}
                    ${net.cname ? html`<span class="tag tag--warning mx-anomaly-tag" title="${t.mx_cname_hint}">CNAME → ${net.cname}</span>` : raw('')}
                    ${net.unresolved ? html`<span class="tag tag--danger mx-anomaly-tag">${t.mx_unresolved_badge}</span>` : raw('')}
                    ${net.hasPrivateIp ? html`<span class="tag tag--danger mx-anomaly-tag">${t.mx_private_ip_badge}</span>` : raw('')}
                </div>`
                : raw('');
            return html`<div class="mx-record">
                <div class="mx-record__main">
                    <span class="mx-record__priority">${String(mx.priority)}</span>
                    <span class="mx-record__host">${mx.host}</span>
                    ${ttlBadge}
                    ${fipsBadge}
                    <span class="mx-record__tag ${raw(tagClass)}"${tagTitle}>${tagLabel}</span>
                    ${classifyBtn}
                </div>
                ${metaHtml}
            </div>`;
        })}`;
    }
}


export function renderProviderPanel(result) {
    const t = translations[getLanguage()];
    const provBody = document.getElementById('provider-body');

    // Este panel respondía a "quién es el proveedor" con lo único que sabía leer: el MX.
    // Pero el MX es el FILTRO DE ENTRADA, no la plataforma de buzón, y con un gateway
    // delante las dos respuestas son distintas. Ahora se muestran los dos ejes por
    // separado, cada uno diciendo solo lo que su evidencia sostiene.
    const mh = result.mailHosting;

    const hostingHtml = mh
        ? html`<div class="info-block info-block--spaced">
            <div class="info-block__label">${t.mailbox_platform_label}</div>
            <div class="info-block__value">${mailHostingPlatform(mh, t)}${hostingBadge(mh, t)}</div>
            ${mh.tenant ? html`<div class="info-block__detail">${t.mh_tenant_label}: ${mh.tenant}</div>` : raw('')}
            ${mh.entraTenant ? html`<div class="info-block__detail">${t.mh_entra_label}: ${entraTenantText(mh, t)}</div>` : raw('')}
        </div>
        <div class="info-block info-block--spaced">
            <div class="info-block__label">${t.panel_mail_hosting_label}</div>
            <div class="info-block__value">${displayMailHosting(mh, t)}</div>
            <div class="info-block__detail">${mailHostingDetail(mh, t)}</div>
            ${hostingEvidenceHtml(mh, t)}
            ${hostingNotesHtml(mh, t)}
            <div class="info-block__detail info-block__detail--muted">${t.mail_hosting_disclaimer}</div>
        </div>`
        : raw('');

    provBody.innerHTML = html`
        <div class="info-block">
            <div class="info-block__label">${t.inbound_filter_label}</div>
            <div class="info-block__value">${displayInboundFilter(result, t)}</div>
            <div class="info-block__detail">${inboundFilterSource(result, t)}</div>
        </div>
        ${hostingHtml}
        ${identityHtml(result.identity, t, result.mailHosting && result.mailHosting.platform)}`;
}

/**
 * Quién gestiona el inicio de sesión: Microsoft (gestionado / federado con Okta, AD FS…)
 * y los proveedores que publica el DNS del dominio.
 */
function identityHtml(identity, t, platform) {
    const v = identityView(identity, t, platform);
    if (!v) return raw('');
    return html`<div class="info-block info-block--spaced identity-block">
        <div class="info-block__label">${t.identity_label}</div>
        <div class="info-block__value${raw(v.muted ? ' info-block__value--muted' : '')}">${v.value}</div>
        ${v.detail ? html`<div class="info-block__detail">${v.detail}</div>` : raw('')}
        ${v.notes.map(n => html`<div class="info-block__detail info-block__detail--muted">${n}</div>`)}
        ${v.hints.length ? html`<div class="info-block__detail">${t.identity_dns_hint_label}: ${v.hints.join(' · ')}</div>` : raw('')}
    </div>`;
}

/**
 * Insignia de confianza. Se omite a propósito cuando el veredicto es 'undetermined':
 * poner "0%" junto a "no determinable" sugeriría una medición donde no hay ninguna.
 */
function hostingBadge(mh, t) {
    if (!mh || mh.kind === 'undetermined' || typeof mh.confidence !== 'number') return raw('');
    const levelLabel = t[`awareness_level_${mh.level}`] || mh.level || '';
    const pct = `${Math.round(mh.confidence * 100)}%`;
    return html`<span class="seg-confidence seg-confidence--${raw(mh.level)}" style="margin-left:8px;font-size:11px;padding:2px 8px;border-radius:6px;font-weight:600;background:rgba(99,102,241,0.12);color:var(--accent-violet);">${levelLabel} · ${pct}</span>`;
}

function hostingEvidenceHtml(mh, t) {
    const items = mailHostingEvidence(mh, t);
    if (!items.length) return raw('');
    return html`<div class="info-block__detail">${t.evidence}: ${items.map((e, i) => html`${raw(i ? ' · ' : '')}${e.label}: ${e.value}`)}</div>`;
}

function hostingNotesHtml(mh, t) {
    const notes = mailHostingNotes(mh, t);
    const low = mh && mh.kind !== 'undetermined' && mh.confidence < 0.55
        ? [t.mh_low_confidence_note]
        : [];
    const all = [...low, ...notes];
    if (!all.length) return raw('');
    return html`${all.map(text => html`<div class="info-block__detail" style="color:var(--accent-amber,#d97706);font-style:italic;">⚠ ${text}</div>`)}`;
}

export function renderSecurityLayersPanel(domain, result) {
    const t = translations[getLanguage()];
    const secBody = document.getElementById('security-body');
    const renderLayer = (entry, kind) => {
        const levelLabel = t[`awareness_level_${entry.level}`] || entry.level || '';
        const pct = typeof entry.score === 'number' ? `${Math.round(entry.score * 100)}%` : '';
        // Confianza < 50%: no afirmamos que se USE el producto; se presenta como
        // hipótesis ("posible — sin evidencia concluyente"), no como capa confirmada.
        const inconclusive = typeof entry.score === 'number' && entry.score < 0.5;
        const labelText = inconclusive
            ? (kind === 'seg' ? t.seg_inconclusive : t.ices_inconclusive)
            : (kind === 'seg' ? t.seg_detected : t.ices_detected);
        const evidence = Array.isArray(entry.evidence) ? entry.evidence : [];
        const badge = entry.level
            ? html`<span class="seg-confidence seg-confidence--${raw(entry.level)}" style="margin-left:8px;font-size:11px;padding:2px 8px;border-radius:6px;font-weight:600;background:rgba(99,102,241,0.12);color:var(--accent-violet);">${levelLabel}${pct ? ` · ${pct}` : ''}</span>`
            : raw('');
        const evidenceHtml = evidence.length
            ? html`<div class="info-block__detail">${t.evidence}: ${evidence.map((e, i) => html`${raw(i ? ' · ' : '')}${t[`seg_signal_${e.signal}`] || e.signal}: ${e.value}`)}</div>`
            : html`<div class="info-block__detail">${t.evidence}: ${entry.source}</div>`;
        const inconclusiveHtml = inconclusive
            ? html`<div class="info-block__detail" style="color:var(--accent-amber,#d97706);font-style:italic;">⚠ ${t.seg_low_confidence_note}</div>`
            : raw('');
        const unconfirmedHtml = entry.unconfirmed
            ? html`<div class="info-block__detail" style="color:var(--accent-amber,#d97706);font-style:italic;">⚠ ${t.seg_unconfirmed_mx}</div>`
            : raw('');
        return html`<div class="info-block">
            <div class="info-block__label">${labelText}</div>
            <div class="info-block__value">${entry.name}${badge}</div>
            ${evidenceHtml}
            ${inconclusiveHtml}
            ${unconfirmedHtml}
        </div>`;
    };

    // MX que apuntan a un dominio externo que el diccionario no reconoce. NO se
    // afirma que sean un gateway (ese era justo el falso positivo): se describe lo
    // que se ve y se ofrece añadirlo al diccionario para que la próxima vez sí se
    // identifique con nombre y categoría.
    const unidentified = [];
    const seenRoots = new Set();
    const orgDomain = result.dmarcOrgDomain || null;
    for (const mx of result.mxRecords || []) {
        const id = identifyMX(mx.host, domain, orgDomain);
        if (id.type === 'unknown' && id.external && !seenRoots.has(id.name)) {
            seenRoots.add(id.name);
            unidentified.push(id);
        }
    }
    const unidentifiedHtml = unidentified.length
        ? html`${unidentified.map(id => html`<div class="info-block info-block--spaced">
            <div class="info-block__label">${t.mx_unidentified_label}</div>
            <div class="info-block__value">${id.name}</div>
            <div class="info-block__detail">${id.sameBrand ? t.mx_unidentified_same_brand : t.mx_unidentified_detail}</div>
            <button type="button" class="kb-add-btn" data-kb-domain="${id.name}" data-kb-list="mx"
                title="${t.add_to_db_tooltip}">${t.add_to_db}</button>
        </div>`)}`
        : raw('');

    if (result.segList.length > 0 || result.icesList.length > 0) {
        secBody.innerHTML = html`${result.segList.map(seg => renderLayer(seg, 'seg'))}${result.icesList.map(ices => renderLayer(ices, 'ices'))}${unidentifiedHtml}`;
    } else {
        secBody.innerHTML = html`<div class="info-block">
            <div class="info-block__label">${t.no_evidence_dns}</div>
            <div class="info-block__value">${t.no_seg_ices_detected}</div>
            <div class="info-block__detail">${t.no_seg_ices_detail}</div>
        </div>
        ${unidentifiedHtml}
        <div class="info-block info-block--spaced">
            <div class="info-block__detail info-block__detail--muted">${t.ices_api_blindspot}</div>
        </div>`;
    }
}
