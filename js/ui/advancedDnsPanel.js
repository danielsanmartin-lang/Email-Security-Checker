// ui/advancedDnsPanel.js
// Panel de DNS avanzado: MTA-STS (incluida la cobertura de los MX), TLS-RPT, DNSSEC,
// DANE, SRV, proveedor de DNS y tokens de verificación TXT.
import { html, raw } from '../utils.js';
import { mtaStsState, MTA_STS_STATE_VIEW, dnssecState, daneHostView, formatTtl } from '../viewmodel.js';

export function renderAdvancedDNS(result, lang, t) {
    const body = document.getElementById('advanced-dns-body');
    if (!body) return;

    let out = '<div class="advanced-dns-grid">';

    // === MTA-STS ===
    // Que el navegador no pueda (o no deba) DESCARGAR la política no la vuelve inválida,
    // y una política en testing es válida aunque no se aplique: el estado sale de
    // mtaStsState(), el mismo que usa el informe, y no acusa al dominio de lo que no es.
    const mtaState = mtaStsState(result);
    const mtaView = MTA_STS_STATE_VIEW[mtaState];
    const mtaPolicyValid = mtaState === 'enforced';
    const mtaPolicyPartial = mtaState === 'invalid';
    const mtaBadgeClass = `badge--${mtaView.tone}`;
    const mtaBadgeText = t[mtaView.key];

    const mtaTtl = result.mtaSts ? formatTtl(result.mtaSts.ttl) : null;
    out += '<div class="advanced-dns-section">';
    out += html`<div class="advanced-dns-section__header">
        <h4 class="advanced-dns-section__title">${t.adv_mta_sts_title}${mtaTtl ? html` <span class="ttl-badge" title="TTL: ${String(result.mtaSts.ttl)} s">TTL ${mtaTtl}</span>` : raw('')}</h4>
        <span class="advanced-dns-section__badge ${mtaBadgeClass}">${mtaBadgeText}</span>
    </div>`;
    if (result.mtaSts) {
        const policy = result.mtaSts.policy || {};
        const mtaRawHtml = result.mtaSts.multiple && Array.isArray(result.mtaSts.records)
            ? html`${result.mtaSts.records.map(r => html`<div class="record-duplicate">${r}</div>`)}`
            : html`${result.mtaSts.record}`;
        out += html`<div class="advanced-dns-section__body">
            <div class="info-block">
                <div class="info-block__label">${t.adv_mta_sts_id}</div>
                <div class="info-block__value" style="font-family:'JetBrains Mono',monospace;font-size:13px;">${result.mtaSts.id || '—'}</div>
            </div>
            <div class="panel__raw-record" style="margin-top:8px;font-size:12px;">${mtaRawHtml}</div>`;
        if (policy.url) {
            out += html`<div class="info-block" style="margin-top:12px;">
                <div class="info-block__label">${t.adv_mta_sts_policy_url}</div>
                <div class="info-block__value" style="font-family:'JetBrains Mono',monospace;font-size:12px;word-break:break-all;">${policy.url}</div>
            </div>`;
        }
        if (policy.httpStatus != null) {
            out += html`<div class="info-block" style="margin-top:8px;">
                <div class="info-block__label">${t.adv_mta_sts_policy_http}</div>
                <div class="info-block__value" style="font-family:'JetBrains Mono',monospace;font-size:13px;">${String(policy.httpStatus)}</div>
            </div>`;
        }
        if (policy.mode) {
            out += html`<div class="info-block" style="margin-top:8px;">
                <div class="info-block__label">${t.adv_mta_sts_policy_mode}</div>
                <div class="info-block__value" style="font-family:'JetBrains Mono',monospace;font-size:13px;">${policy.mode}</div>
            </div>`;
        } else if (mtaPolicyPartial && !policy.error) {
            out += html`<div class="info-block" style="margin-top:8px;">
                <div class="info-block__label">${t.adv_mta_sts_policy_mode}</div>
                <div class="info-block__value" style="font-size:13px;color:var(--accent-rose);">—</div>
            </div>`;
        }
        if (policy.error) {
            out += html`<div class="info-block" style="margin-top:8px;">
                <div class="info-block__label">${t.adv_mta_sts_policy_error}</div>
                <div class="info-block__value" style="font-size:13px;color:var(--accent-rose);">${policy.error}</div>
            </div>`;
        }
        if (policy.body && mtaPolicyValid) {
            // html`` ya escapa: escapar además a mano mostraba "&lt;" literal en pantalla.
            out += html`<div class="panel__raw-record" style="margin-top:8px;font-size:12px;white-space:pre-wrap;">${policy.body}</div>`;
        }
        out += html`</div>`;
    } else {
        out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_mta_sts_desc}</p></div>`;
    }
    out += '</div>';

    // === TLS-RPT ===
    const tlsTtl = result.tlsRpt ? formatTtl(result.tlsRpt.ttl) : null;
    const tlsMultiple = !!(result.tlsRpt && result.tlsRpt.multiple);
    const tlsBadgeCls = !result.tlsRpt ? 'badge--neutral' : tlsMultiple ? 'badge--danger' : 'badge--success';
    const tlsBadgeTxt = !result.tlsRpt ? t.adv_tls_rpt_not_configured : tlsMultiple ? t.adv_tls_rpt_multiple : t.adv_tls_rpt_configured;
    out += '<div class="advanced-dns-section">';
    out += html`<div class="advanced-dns-section__header">
        <h4 class="advanced-dns-section__title">${t.adv_tls_rpt_title}${tlsTtl ? html` <span class="ttl-badge" title="TTL: ${String(result.tlsRpt.ttl)} s">TTL ${tlsTtl}</span>` : raw('')}</h4>
        <span class="advanced-dns-section__badge ${tlsBadgeCls}">${tlsBadgeTxt}</span>
    </div>`;
    if (result.tlsRpt) {
        const tlsRawHtml = tlsMultiple && Array.isArray(result.tlsRpt.records)
            ? html`${result.tlsRpt.records.map(r => html`<div class="record-duplicate">${r}</div>`)}`
            : html`${result.tlsRpt.record}`;
        let tlsBody = html`<div class="panel__raw-record" style="font-size:12px;margin-bottom:8px;">${tlsRawHtml}</div>`;
        if (result.tlsrptReporters && result.tlsrptReporters.length > 0) {
            tlsBody += html`<div style="display:flex;flex-direction:column;gap:6px;">`;
            for (const r of result.tlsrptReporters) {
                tlsBody += html`<div class="reporting-item" style="padding:8px 12px;">
                    <div class="reporting-item__type">${t.adv_tls_rpt_dest}</div>
                    <div class="reporting-item__value" style="font-size:13px;">${r.uri}</div>
                    ${r.reporter ? html`<div class="reporting-item__service">${t.adv_tls_rpt_reporter}: ${r.reporter}</div>` : raw('')}
                </div>`;
            }
            tlsBody += '</div>';
        }
        out += html`<div class="advanced-dns-section__body">${raw(tlsBody)}</div>`;
    } else {
        out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_tls_rpt_desc}</p></div>`;
    }
    out += '</div>';

    // === NS Provider ===
    out += '<div class="advanced-dns-section">';
    out += html`<div class="advanced-dns-section__header">
        <h4 class="advanced-dns-section__title">${t.adv_ns_title}</h4>
    </div>`;
    if (result.nsProvider) {
        let nsBody = html`<div class="info-block">
            <div class="info-block__value">${result.nsProvider.name}</div>
        </div>`;
        if (result.nsProvider.hint) {
            nsBody += html`<div class="info-block" style="margin-top:6px;">
                <div class="info-block__label">${t.adv_ns_hint}</div>
                <div class="info-block__detail" style="color:var(--accent-violet);">${result.nsProvider.hint}</div>
            </div>`;
        }
        if (result.nsRecords && result.nsRecords.length > 0) {
            nsBody += html`<div class="info-block" style="margin-top:6px;">
                <div class="info-block__label">${t.adv_ns_servers}</div>
                <div class="info-block__detail" style="font-family:'JetBrains Mono',monospace;font-size:12px;">${result.nsRecords.join(', ')}</div>
            </div>`;
        }
        out += html`<div class="advanced-dns-section__body">${raw(nsBody)}</div>`;
    } else if (result.nsRecords && result.nsRecords.length > 0) {
        out += html`<div class="advanced-dns-section__body">
            <div class="info-block">
                <div class="info-block__label">${t.adv_ns_servers}</div>
                <div class="info-block__detail" style="font-family:'JetBrains Mono',monospace;font-size:12px;">${result.nsRecords.join(', ')}</div>
            </div>
        </div>`;
    } else {
        out += html`<div class="advanced-dns-section__body"><p class="no-data">—</p></div>`;
    }
    out += '</div>';

    // === SRV Records ===
    out += '<div class="advanced-dns-section">';
    out += html`<div class="advanced-dns-section__header">
        <h4 class="advanced-dns-section__title">${t.adv_srv_title}</h4>
    </div>`;
    if (result.srvRecords && Object.keys(result.srvRecords).length > 0) {
        let srvBody = '<div style="display:flex;flex-direction:column;gap:8px;">';
        let foundSrv = false;
        for (const [key, records] of Object.entries(result.srvRecords)) {
            if (records && records.length > 0) {
                foundSrv = true;
                srvBody += html`<div class="info-block" style="margin-top:6px;">
                    <div class="info-block__label" style="text-transform: capitalize;">${key}</div>
                    <div class="info-block__detail" style="font-family:'JetBrains Mono',monospace;font-size:12px;">
                        ${records.map((r, i) => html`${raw(i ? '<br>' : '')}${r.target}:${r.port} (prio:${r.priority}, weight:${r.weight})`)}
                    </div>
                </div>`;
            }
        }
        srvBody += '</div>';
        if (foundSrv) {
            out += html`<div class="advanced-dns-section__body">${raw(srvBody)}</div>`;
        } else {
            out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_srv_none}</p></div>`;
        }
    } else {
        out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_srv_none}</p></div>`;
    }
    out += '</div>';

    // === DANE / TLSA ===
    let hasDane = false;
    if (result.daneRecords) {
        for (const mx in result.daneRecords) {
            if (Array.isArray(result.daneRecords[mx]) && result.daneRecords[mx].length > 0) {
                hasDane = true;
                break;
            }
        }
    }
    out += '<div class="advanced-dns-section">';
    out += html`<div class="advanced-dns-section__header">
        <h4 class="advanced-dns-section__title">${t.adv_dane_title}</h4>
        <span class="advanced-dns-section__badge ${hasDane ? 'badge--success' : 'badge--neutral'}">${hasDane ? t.adv_dane_configured : t.adv_dane_not_configured}</span>
    </div>`;
    if (hasDane) {
        const daneItems = [];
        for (const mx in result.daneRecords) {
            const recs = result.daneRecords[mx];
            if (!Array.isArray(recs) || recs.length === 0) continue;
            const info = daneHostView(mx, recs, result, t);
            const validationBadge = info.validationText
                ? html` <span class="tag tag--${raw(info.validationTone)}">${info.validationText}</span>`
                : raw('');
            const parsedTags = html`<div class="dane-tlsa-decoded">${info.decoded.map(d => html`<span class="tag tag--${raw(d.valid ? 'provider' : 'danger')}">${d.summary}</span>`)}</div>`;
            daneItems.push(html`<div class="info-block" style="margin-top:6px;">
                <div class="info-block__label">${mx}${validationBadge}</div>
                ${parsedTags}
                <div class="panel__raw-record" style="font-size:11px;font-family:'JetBrains Mono',monospace;word-break:break-all;margin-top:4px;">
                    ${recs.map((r, i) => html`${raw(i ? '<br>' : '')}${r}`)}
                </div>
            </div>`);
        }
        out += html`<div class="advanced-dns-section__body"><div style="display:flex;flex-direction:column;gap:8px;">${daneItems}</div></div>`;
    } else {
        out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_dane_none}</p></div>`;
    }
    out += '</div>';

    // === DNSSEC ===
    // Firmada pero sin validar (DNSKEY sin AD) no protege nada: se distingue de "firmada".
    const dnssecStatus = dnssecState(result.dnssec);
    const dnssecSigned = dnssecStatus !== 'unsigned';
    const dnssecBadge = { validated: ['badge--success', t.adv_dnssec_signed], unvalidated: ['badge--warning', t.adv_dnssec_unvalidated], unsigned: ['badge--neutral', t.adv_dnssec_unsigned] }[dnssecStatus];
    out += '<div class="advanced-dns-section">';
    out += html`<div class="advanced-dns-section__header">
        <h4 class="advanced-dns-section__title">${t.adv_dnssec_title}</h4>
        <span class="advanced-dns-section__badge ${dnssecBadge[0]}">${dnssecBadge[1]}</span>
    </div>`;
    if (dnssecStatus === 'unvalidated') {
        out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_dnssec_unvalidated_desc}</p></div>`;
    } else if (dnssecSigned) {
        out += html`<div class="advanced-dns-section__body">
            <div class="info-block">
                <div class="info-block__detail">${t.adv_dnssec_signed_desc}</div>
                ${result.dnssec.ad ? html`<div class="info-block__detail" style="color:var(--accent-emerald);margin-top:4px;">${t.adv_dnssec_validated}</div>` : raw('')}
            </div>
        </div>`;
    } else {
        out += html`<div class="advanced-dns-section__body"><p class="no-data" style="font-size:13px;">${t.adv_dnssec_desc}</p></div>`;
    }
    out += '</div>';

    out += '</div>'; // close advanced-dns-grid

    // === TXT Verifications ===
    out += html`<div style="border-top:1px solid var(--border);margin-top:16px;padding-top:16px;">`;
    out += html`<h4 style="font-size:14px;font-weight:600;margin-bottom:12px;color:var(--text-primary);">${t.adv_txt_title}</h4>`;

    if (result.txtVerifications && result.txtVerifications.length > 0) {
        const securityTxt = result.txtVerifications.filter(v => ['seg', 'ices'].includes(v.category));
        const otherTxt = result.txtVerifications.filter(v => !['seg', 'ices'].includes(v.category));

        if (securityTxt.length > 0) {
            out += html`<div style="margin-bottom:12px;"><span style="font-size:12px;font-weight:600;color:var(--accent-violet);text-transform:uppercase;letter-spacing:0.5px;">${t.adv_txt_security_label}</span></div>`;
            out += '<div class="txt-verifications-grid">';
            for (const v of securityTxt) {
                const catColor = v.category === 'ices' ? 'var(--accent-violet)' : 'var(--accent-purple)';
                out += html`<div class="txt-verification-item txt-verification-item--security">
                    <div class="txt-verification-item__name">${v.name}</div>
                    <div class="txt-verification-item__category" style="color:${catColor};">${v.category.toUpperCase()}</div>
                    <div class="txt-verification-item__record">${v.record}</div>
                </div>`;
            }
            out += '</div>';
        }

        if (otherTxt.length > 0) {
            out += html`<div style="margin-top:${securityTxt.length > 0 ? '16px' : '0'};margin-bottom:12px;"><span style="font-size:12px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px;">${t.adv_txt_other_label}</span></div>`;
            out += '<div class="txt-verifications-grid">';
            for (const v of otherTxt) {
                out += html`<div class="txt-verification-item">
                    <div class="txt-verification-item__name">${v.name}</div>
                    <div class="txt-verification-item__category">${t.category_defaults[v.category] || v.category}</div>
                    <div class="txt-verification-item__record">${v.record}</div>
                </div>`;
            }
            out += '</div>';
        }
    } else {
        out += html`<p class="no-data">${t.adv_txt_none}</p>`;
    }

    out += '</div>';

    body.innerHTML = raw(out);
}

// Construye la tarjeta de un vendor (compartida por la detección DNS y la de cabeceras).
