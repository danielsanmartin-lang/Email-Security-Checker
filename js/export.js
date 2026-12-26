import { state } from './state.js';
import { identifySPFService, identifyDMARCReporter, identifyMX } from './analyzer.js';
import { getLanguage, getLocale } from './lang.js';
import { translations } from './i18n.js';
import { escapeHtml } from './parsers.js';
import { copyReportToDocs } from './docsExport.js';
import { RISK_RANK, ESTABLISHED_DOMAIN_YEARS } from './lookalike.js';
import { NEW_DOMAIN_DAYS } from './rdap.js';
import { getSettings } from './settings.js';
import { buildTechStack, detectDmarcTools } from './techStack.js';

import {
    identityView,
    spoofingView,
    attacksView,
    getCategoryLabel,
    formatProviderSource,
    displayProvider,
    displayInboundFilter,
    displayMailHosting,
    mailHostingDetail,
    mailHostingPlatform,
    mailHostingEvidence,
    mailHostingNotes,
    resolveFindingText,
    dmarcPolicySummary,
    mtaStsState,
    MTA_STS_STATE_VIEW,
    dnssecState,
    serviceDescription,
    rblListedCount,
    spfQualifierResult,
    rblCheckStatus,
    postureText,
    filteringText,
    scoreFormula,
    gradeMeaning,
    entraTenantText,
    lookalikeCertView,
    lookalikeAgeView,
    lookalikeRiskView,
    lookalikeAlerts,
    benchmarkText,
    dkimDetailsView,
    daneHostView,
    mxNetworkView,
    vendorNote,
    formatTtl,
    domainRdapView
} from './viewmodel.js';
import { buildRemediation } from './remediation.js';

// Árbol de lookups SPF en tema claro (para el informe exportado, no la UI oscura).
function renderSpfTreeLight(tree, t = {}) {
    if (!tree) return '';
    const err = tree.error ? ` <span style="color:#dc2626;">[${escapeHtml(tree.error)}]</span>` : '';
    const kids = (tree.children && tree.children.length)
        ? `<ul style="margin:2px 0 2px 0; padding-left:18px;">` + tree.children.map(c => {
            if (c.tree) {
                const cost = 1 + (c.tree.lookups || 0);
                return `<li><span style="color:#4f46e5; font-weight:600;">${escapeHtml(c.type)}</span>: <span style="color:#4f46e5; font-size:11px; font-weight:600;">+${cost}</span> ${renderSpfTreeLight(c.tree, t)}</li>`;
            }
            const voidBadge = c.void === true ? ` <span style="background:#fee2e2; color:#dc2626; font-size:10px; font-weight:700; padding:1px 5px; border-radius:4px;">${escapeHtml(t.spf_tree_void_tag || 'VOID')}</span>` : '';
            const macroBadge = c.macro === true ? ` <span style="background:#e2e8f0; color:#475569; font-size:10px; font-weight:600; padding:1px 5px; border-radius:4px;">${escapeHtml(t.spf_tree_macro_tag || 'MACRO')}</span>` : '';
            return `<li><span style="color:#4f46e5; font-weight:600;">${escapeHtml(c.type)}</span>: ${escapeHtml(c.target || '')}${voidBadge}${macroBadge}</li>`;
        }).join('') + `</ul>`
        : '';
    return `<ul style="list-style:none; margin:0; padding-left:0; font-family:monospace; font-size:12px; color:#334155;">`
        + `<li><strong>${escapeHtml(tree.domain)}</strong> <span style="color:#64748b;">(${tree.lookups} lookups)</span>${err}${kids}</li></ul>`;
}

// Celda del informe para lookalikeAgeView / lookalikeCertView: en rojo solo lo que es alarma
// (dominio nuevo, o certificado reciente en un dominio nuevo). `extra` va detrás (emisor).
function reportViewCell(view, extra) {
    const color = view && view.tone === 'danger' ? '#dc2626' : '#64748b';
    const text = view ? view.text + (extra ? ` · ${extra}` : '') : '—';
    return `<td style="padding: 6px 8px; border: 1px solid #e2e8f0; color: ${color};">${escapeHtml(text)}</td>`;
}

export function generateReportHTML() {
    if (!state.currentResult || !state.currentDomain) return '';
    const { currentResult, currentDomain } = state;
    const lang = getLanguage();
    const t = translations[lang];
    // Fecha del escaneo (no la de exportación): un informe generado más tarde debe
    // reflejar cuándo se hizo realmente el análisis.
    const d = (currentResult.scannedAt ? new Date(currentResult.scannedAt) : new Date())
        .toLocaleDateString(getLocale(lang));
    
    const layerEvidence = (entry) => {
        const ev = Array.isArray(entry.evidence) ? entry.evidence : [];
        if (!ev.length) return escapeHtml(entry.source || '');
        return ev.map(e => `${escapeHtml(t[`seg_signal_${e.signal}`] || e.signal)}: ${escapeHtml(e.value)}`).join(' · ');
    };
    const layerLevel = (entry) => {
        const lvl = t[`awareness_level_${entry.level}`] || entry.level || '';
        const pct = typeof entry.score === 'number' ? ` ${Math.round(entry.score * 100)}%` : '';
        return lvl ? ` <span style="font-size:11px;color:#6366f1;font-weight:600;">(${t.confidence_label}: ${escapeHtml(lvl)}${escapeHtml(pct)})</span>` : '';
    };
    const layerUnconfirmed = (entry) =>
        entry.unconfirmed
            ? `<br><small style="color: #d97706; font-style: italic;">⚠ ${escapeHtml(t.seg_unconfirmed_mx)}</small>`
            : '';
    // Confianza < 50%: no se afirma el uso del producto; se etiqueta como "posible"
    // y se añade la nota de baja confianza (coherente con la tarjeta de la UI).
    const isInconclusive = (entry) => typeof entry.score === 'number' && entry.score < 0.5;
    const layerLowConfidence = (entry) =>
        isInconclusive(entry)
            ? `<br><small style="color: #d97706; font-style: italic;">⚠ ${escapeHtml(t.seg_low_confidence_note)}</small>`
            : '';
    const layerItem = (entry, label, inconclusiveLabel) =>
        `<li style="margin-bottom: 10px;"><strong>${isInconclusive(entry) ? inconclusiveLabel : label}:</strong> <span style="color: #4f46e5; font-weight: bold;">${escapeHtml(entry.name)}</span>${layerLevel(entry)} <br><small style="color: #64748b;">${t.evidence}: ${layerEvidence(entry)}</small>${layerLowConfidence(entry)}${layerUnconfirmed(entry)}</li>`;

    // Hospedaje del correo. El informe enumera los campos uno a uno, así que un campo
    // nuevo del result se perdería en silencio si no se añade aquí explícitamente.
    let mailHostingHtml = '';
    const mh = currentResult.mailHosting;
    if (mh) {
        const evidence = mailHostingEvidence(mh, t)
            .map(e => `${escapeHtml(e.label)}: ${escapeHtml(e.value)}`).join(' · ');
        const notes = mailHostingNotes(mh, t)
            .map(n => `<p style="color: #d97706; font-style: italic; font-family: sans-serif; font-size: 12px; margin: 4px 0;">⚠ ${escapeHtml(n)}</p>`).join('');
        // Sin insignia de porcentaje cuando no es determinable: un "0%" al lado de
        // "no determinable" sugeriría una medición donde no hay ninguna.
        const conf = mh.kind === 'undetermined'
            ? ''
            : ` <span style="color: #64748b; font-size: 12px;">(${t.confidence_label}: ${escapeHtml(t[`awareness_level_${mh.level}`] || mh.level)} ${Math.round(mh.confidence * 100)}%)</span>`;
        mailHostingHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🏢 ${t.panel_mail_hosting_label}</h2>`
            + `<ul style="background-color: #f8fafc; border: 1px solid #e2e8f0; padding: 15px 15px 15px 35px; border-radius: 8px; font-family: sans-serif; font-size: 13px;">`
            + `<li><strong>${t.inbound_filter_label}:</strong> ${escapeHtml(displayInboundFilter(currentResult, t))}</li>`
            + `<li><strong>${t.mailbox_platform_label}:</strong> ${escapeHtml(mailHostingPlatform(mh, t))}`
            + (mh.tenant ? ` <small style="color: #64748b;">(${t.mh_tenant_label}: ${escapeHtml(mh.tenant)})</small>` : '')
            + (mh.entraTenant ? `<br><small style="color: #64748b;">${t.mh_entra_label}: ${escapeHtml(entraTenantText(mh, t))}</small>` : '')
            + `</li>`
            + `<li><strong>${t.panel_mail_hosting_label}:</strong> ${escapeHtml(displayMailHosting(mh, t))}${conf}`
            + `<br><small style="color: #64748b;">${escapeHtml(mailHostingDetail(mh, t))}</small>`
            + (evidence ? `<br><small style="color: #64748b;">${t.evidence}: ${evidence}</small>` : '')
            + `</li></ul>`
            + notes
            + `<p style="color: #94a3b8; font-style: italic; font-family: sans-serif; font-size: 12px;">${escapeHtml(t.mail_hosting_disclaimer)}</p>`;
    }

    let segHtml = '';
    if (currentResult.segList.length > 0 || currentResult.icesList.length > 0) {
        segHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🛡️ ${t.panel_security_title}</h2><ul style="background-color: #f8fafc; border: 1px solid #e2e8f0; padding: 15px 15px 15px 35px; border-radius: 8px; font-family: sans-serif; font-size: 13px;">`;
        for (const seg of currentResult.segList) segHtml += layerItem(seg, t.report_seg_label, t.seg_inconclusive);
        for (const ices of currentResult.icesList) segHtml += layerItem(ices, t.ices_detected, t.ices_inconclusive);
        segHtml += `</ul>`;
    } else {
        segHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🛡️ ${t.panel_security_title}</h2><p style="color: #64748b; font-style: italic; font-family: sans-serif; font-size: 13px;">${t.no_seg_ices_detected}. ${t.no_seg_ices_detail}</p><p style="color: #94a3b8; font-style: italic; font-family: sans-serif; font-size: 12px;">${t.ices_api_blindspot}</p>`;
    }

    let servicesHtml = '';
    if (currentResult.spfServices.length > 0) {
        servicesHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">${t.report_services_title}</h2><ul style="font-family: sans-serif; font-size: 13px; line-height: 1.5; padding-left: 20px;">`;
        for (const svc of currentResult.spfServices) {
            const desc = serviceDescription(t, svc);
            const localizedCatLabel = getCategoryLabel(svc, lang);
            servicesHtml += `<li style="margin-bottom: 12px;"><strong>${escapeHtml(svc.name)}</strong> - <span style="color: #0284c7; font-weight: 600;">${escapeHtml(localizedCatLabel)}</span><br><small style="color: #475569;">${desc} (${t.report_spf_rule}: <code>${escapeHtml(svc.raw)}</code>)</small></li>`;
        }
        servicesHtml += `</ul>`;
    }

    const levelColors = {
        alta: '#10b981',
        media: '#f59e0b',
        baja: '#f43f5e'
    };

    let awarenessHtml = '';
    let awarenessSummaryLine = '';
    if (currentResult.awarenessResult) {
        const ar = currentResult.awarenessResult;
        const panelTitle = t.panel_awareness_title || 'Security Awareness / Phishing Simulation Detector';
        
        let vendorsHtml = '';
        if (ar.detectedVendors && ar.detectedVendors.length > 0) {
            vendorsHtml = ar.detectedVendors.map(v => {
                const lvlLabel = t[`awareness_level_${v.level}`] || v.level;
                const pct = Math.round(v.score * 100);
                const color = levelColors[v.level] || '#f43f5e';
                
                const evidenceHtml = v.evidence.map(e => {
                    const signal = t[`awareness_signal_${e.signal}`] || e.signal;
                    return `<span style="display: inline-block; background-color: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 4px; padding: 3px 8px; margin: 3px; font-size: 11px; color: #475569; font-family: sans-serif;"><strong>${escapeHtml(signal)}:</strong> ${escapeHtml(e.value)}</span>`;
                }).join('');
                
                const notesHtml = vendorNote(v, t) ? `
                    <div style="margin-top: 8px; font-size: 12px; color: #475569; border-top: 1px dashed #e2e8f0; padding-top: 6px; font-family: sans-serif;">
                        <strong>${t.awareness_vendor_notes || 'Notes'}:</strong> ${escapeHtml(vendorNote(v, t))}
                    </div>
                ` : '';

                return `
                    <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-bottom: 15px; text-align: left;">
                        <table border="0" cellpadding="0" cellspacing="0" style="width: 100%; margin-bottom: 8px;">
                            <tr>
                                <td style="font-weight: bold; color: #1e293b; font-size: 14px; font-family: sans-serif; text-align: left;">${escapeHtml(v.displayName)}</td>
                                <td style="text-align: right; width: 150px;">
                                    <span style="background-color: ${color}; color: #ffffff; font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: sans-serif; text-transform: uppercase;">${escapeHtml(lvlLabel)} (${pct}%)</span>
                                </td>
                            </tr>
                        </table>
                        <div style="background-color: #e2e8f0; height: 6px; border-radius: 3px; overflow: hidden; margin-bottom: 10px;">
                            <table border="0" cellpadding="0" cellspacing="0" style="width: 100%; height: 100%;">
                                <tr>
                                    <td style="background-color: ${color}; width: ${pct}%; height: 100%;"></td>
                                    <td style="width: ${100 - pct}%; height: 100%;"></td>
                                </tr>
                            </table>
                        </div>
                        <div style="font-family: sans-serif; font-size: 12px; font-weight: bold; color: #64748b; margin-bottom: 4px; text-align: left;">${t.awareness_evidence_label || 'Evidence'}:</div>
                        <div style="margin-left: -3px; margin-right: -3px; text-align: left;">
                            ${evidenceHtml}
                        </div>
                        ${notesHtml}
                    </div>
                `;
            }).join('');
        } else {
            vendorsHtml = `<p style="color: #64748b; font-style: italic; font-family: sans-serif; font-size: 13px; text-align: left;">${t.awareness_no_vendors}</p>`;
        }
        
        let warningsHtml = '';
        if (ar.spfPermError) {
            warningsHtml += `
                <div style="background-color: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 10px; color: #b45309; font-size: 12px; font-family: sans-serif; margin-bottom: 10px; text-align: left; line-height: 1.4;">
                    <strong>⚠ SPF PermError:</strong> ${t.awareness_spf_perm_error || 'SPF chain exceeds 10 lookups.'}
                </div>
            `;
        }
        
        // Un sondeo incompleto condiciona todo el bloque: sin esto, el informe presentaría
        // como "no se detectó nada" lo que en realidad fue "no se pudo comprobar".
        if (ar.dnsIncomplete) {
            warningsHtml += `
                <div style="background-color: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 10px; color: #b45309; font-size: 12px; font-family: sans-serif; margin-bottom: 10px; text-align: left; line-height: 1.4;">
                    <strong>⚠</strong> ${escapeHtml((t.awareness_dns_incomplete || '').split('{n}').join(String(ar.dnsFailedQueries || 0)))}
                </div>
            `;
        }

        // Solo la constatación del punto ciego, NUNCA la pista sobre el analizador de
        // cabeceras: en un PDF no hay ningún "abajo" al que mandar al lector.
        warningsHtml += `
            <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; color: #64748b; font-size: 12px; font-family: sans-serif; margin-bottom: 10px; text-align: left; line-height: 1.4;">
                <strong>${t.awareness_blind_spot || 'Blind spot'}:</strong> ${t.awareness_blind_spot_ms}
            </div>
        `;
        
        let generalNotesHtml = '';
        if (ar.notes && ar.notes.length > 0) {
            const filteredNotes = [t.awareness_note_ct, t.awareness_note_direct];
            if (filteredNotes.length > 0) {
                generalNotesHtml = `
                    <div style="margin-top: 15px; text-align: left;">
                        <div style="font-family: sans-serif; font-size: 12.5px; font-weight: bold; color: #475569; margin-bottom: 6px; text-align: left;">${t.awareness_notes_title || 'Notes'}:</div>
                        <ul style="padding-left: 20px; font-family: sans-serif; font-size: 12px; color: #475569; line-height: 1.5; margin: 0; text-align: left;">
                            ${filteredNotes.map(n => `<li>${escapeHtml(n)}</li>`).join('')}
                        </ul>
                    </div>
                `;
            }
        }
        
        // Señales indirectas: se listan como pista para quien siga la auditoría a mano,
        // pero fuera del bloque de detecciones y diciendo expresamente que no confirman
        // nada. Un MX del fabricante no prueba que el módulo esté contratado.
        let indirectHtml = '';
        if (ar.indirectSignals && ar.indirectSignals.length > 0) {
            indirectHtml = `
                <div style="margin-top: 15px; padding: 12px 14px; border: 1px dashed #cbd5e1; border-radius: 8px; background-color: #f8fafc; text-align: left;">
                    <div style="font-family: sans-serif; font-size: 12.5px; font-weight: bold; color: #64748b; margin-bottom: 4px;">${t.awareness_indirect_title}</div>
                    <p style="font-family: sans-serif; font-size: 11.5px; color: #64748b; line-height: 1.5; margin: 0 0 8px 0;">${t.awareness_indirect_desc}</p>
                    <ul style="padding-left: 20px; font-family: sans-serif; font-size: 12px; color: #475569; line-height: 1.5; margin: 0;">
                        ${ar.indirectSignals.map(v => `<li><strong>${escapeHtml(v.displayName)}</strong> — ${escapeHtml(v.evidence.map(e => `${t[`awareness_signal_${e.signal}`] || e.signal}: ${e.value}`).join(' · '))}</li>`).join('')}
                    </ul>
                </div>
            `;
        }

        awarenessHtml = `
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">👥 ${panelTitle}</h2>
            <div style="margin-top: 15px;">
                ${vendorsHtml}
                ${indirectHtml}
                ${warningsHtml}
                ${generalNotesHtml}
            </div>
        `;

        const count = ar.detectedVendors ? ar.detectedVendors.length : 0;
        const valText = count > 0
            ? `${count} ${count === 1 ? t.report_detected_one : t.detected_plural} (${escapeHtml(ar.detectedVendors.map(v => v.displayName).join(', '))})`
            : t.report_none_detected_dns;
        awarenessSummaryLine = `<li><strong>${t.report_awareness_platforms}:</strong> ${valText}</li>`;
    }

    // Cómo se ha calculado la nota de este dominio: la misma cuenta que el apartado de la
    // interfaz, para que quien lea el informe pueda comprobarla.
    let methodHtml = '';
    const formula = scoreFormula(t, currentResult.scoreCard, getLocale(lang));
    if (formula) {
        methodHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🧮 ${t.method_report_title}</h2>`
            + `<p style="font-family: sans-serif; font-size: 13px; color: #475569; line-height: 1.5;">${escapeHtml(t.method_what_body)}</p>`
            + (formula.formula ? `<p style="font-family: monospace; font-size: 12.5px; background-color: #eef2ff; color: #1e293b; padding: 10px 12px; border-radius: 6px;">${escapeHtml(formula.formula)}</p>` : '')
            + (formula.cap ? `<p style="font-family: sans-serif; font-size: 13px; color: #b45309;">${escapeHtml(t.method_this_cap)} ${escapeHtml(formula.cap)}</p>` : '')
            + `<p style="font-family: sans-serif; font-size: 13px; color: #334155;"><strong>${escapeHtml(formula.final)}</strong> — ${escapeHtml(gradeMeaning(t, currentResult.scoreCard.grade))}</p>`;
    }

    // Dominios parecidos: solo si la búsqueda terminó. Se listan los ajenos con MX, que
    // son los que pueden usarse para el fraude; del resto basta el recuento.
    let lookalikeHtml = '';
    let lookalikeSummaryLine = '';
    const lk = currentResult.lookalikeResult;
    if (lk && Array.isArray(lk.found)) {
        // El mismo veredicto y el mismo orden que el panel: lo más peligroso primero.
        const locale = getLocale(lang);
        const risk = new Map(lk.found.map(f => [f, lookalikeRiskView(f, t, locale)]));
        const count = (level) => lk.found.filter(f => risk.get(f).level === level).length;
        const alerts = lookalikeAlerts(lk.found, t, locale);
        lookalikeSummaryLine = `<li><strong>${t.report_lookalike_risk}:</strong> ${count('high')} / ${count('medium')}`
            + alerts.map(a => `<br><small style="color: #dc2626;">⚠ ${escapeHtml(a.title)}</small>`).join('')
            + `</li>`;
        const alertsHtml = alerts.map(a => `<p style="font-family: sans-serif; font-size: 13px; color: #334155; line-height: 1.5; background-color: #fef2f2; border-left: 3px solid #dc2626; padding: 10px 12px; border-radius: 6px;"><strong style="color: #dc2626;">⚠ ${escapeHtml(a.title)}</strong> ${escapeHtml(a.text)}</p>`).join('');
        const RISK_COLOR = { high: '#dc2626', medium: '#b45309' };
        const sorted = lk.found.map((f, i) => [f, i])
            .sort(([a, i], [b, j]) => (RISK_RANK[risk.get(a).level] - RISK_RANK[risk.get(b).level]) || (i - j))
            .map(([f]) => f);
        const rows = sorted.map(f => `<tr>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0; font-family: monospace;">${escapeHtml(f.domain)}</td>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0;">${escapeHtml(t[`lookalike_technique_${f.technique}`] || f.technique)}</td>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0; font-family: monospace;">${escapeHtml(f.mx[0] || '—')}</td>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0;"><strong style="color: ${RISK_COLOR[risk.get(f).level] || '#64748b'};">${escapeHtml(risk.get(f).text)}</strong>${risk.get(f).reasons.length ? `<br><small style="color: #64748b;">${escapeHtml(risk.get(f).reasons.join(' · '))}</small>` : ''}</td>
                ${reportViewCell(lookalikeAgeView(f, t, locale))}
                ${reportViewCell(lookalikeCertView(f, t, locale), f.cert && f.cert.issuer)}
            </tr>`).join('');
        lookalikeHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🔎 ${t.panel_lookalike_title}</h2>`
            + `<p style="font-family: sans-serif; font-size: 13px; color: #475569; line-height: 1.5;">${escapeHtml(t.lookalike_intro.split('{checked}').join(String(lk.checked)))}</p>`
            + alertsHtml
            + (lk.found.length
                ? `<table border="1" cellpadding="6" cellspacing="0" style="width: 100%; border-collapse: collapse; border: 1px solid #e2e8f0; font-family: sans-serif; font-size: 12.5px; text-align: left;">
                    <tr style="background-color: #312e81; color: #ffffff;">
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.lookalike_col_domain}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.lookalike_col_technique}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.lookalike_col_mx}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.lookalike_col_risk}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.lookalike_col_age}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.lookalike_col_cert}</th>
                    </tr>${rows}</table>`
                    + `<p style="font-family: sans-serif; font-size: 12px; color: #64748b; line-height: 1.5;">${escapeHtml(t.lookalike_risk_note.split('{days}').join(String(NEW_DOMAIN_DAYS)).split('{years}').join(String(ESTABLISHED_DOMAIN_YEARS)))}</p>`
                : `<p style="font-family: sans-serif; font-size: 13px; color: #64748b;">${escapeHtml(t.lookalike_none)}</p>`);
    }

    // Subdominios con correo (Certificate Transparency): solo si la búsqueda terminó.
    let mailSubHtml = '';
    let mailSubSummaryLine = '';
    const ms = currentResult.mailSubdomains;
    if (ms && Array.isArray(ms.found) && ms.ctNames) {
        const spoofableCount = ms.found.filter(f => f.spoofable === true).length;
        mailSubSummaryLine = `<li><strong>${t.report_mailsub_label}:</strong> ${spoofableCount}</li>`;
        const fillN = (text, vars) => Object.entries(vars).reduce((acc, [k, v]) => acc.split(`{${k}}`).join(String(v)), String(text));
        const statusText = (f) => {
            const base = f.spoofable === null ? t.mailsub_unknown : f.spoofable ? t.mailsub_spoofable : t.mailsub_protected;
            if (!f.danglingCname) return base;
            const tk = f.takeoverProvider ? fillN(t.mailsub_takeover_provider, { provider: f.takeoverProvider }) : t.mailsub_dangling_cname;
            return `${base} · ${tk}`;
        };
        const subDetails = (f) => {
            const parts = [[f.sends ? t.mailsub_sends : null, f.receives ? t.mailsub_receives : null].filter(Boolean).join(' · ') || '—'];
            const spfParts = [...(f.spfServices || []), f.spfQualifier || null].filter(Boolean);
            if (spfParts.length) parts.push(`<br><small style="color:#64748b;font-family:monospace;">SPF: ${escapeHtml(spfParts.join(' · '))}</small>`);
            if (f.cname) parts.push(`<br><small style="color:${f.danglingCname ? '#dc2626' : '#64748b'};font-family:monospace;">CNAME → ${escapeHtml(f.cname)}${f.takeoverProvider ? ` (${escapeHtml(f.takeoverProvider)})` : ''}</small>`);
            return parts.join('');
        };
        const rows = ms.found.map(f => `<tr>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0; font-family: monospace;">${escapeHtml(f.name)}</td>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0;">${subDetails(f)}</td>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0; font-family: monospace;">${escapeHtml(f.policy === 'unknown' ? '—' : f.policy)}${f.inherited ? ` <small style="color: #64748b;">(${escapeHtml(t.mailsub_inherited)})</small>` : ''}</td>
                <td style="padding: 6px 8px; border: 1px solid #e2e8f0; color: ${f.danglingCname ? '#dc2626' : f.spoofable ? '#b45309' : '#64748b'};">${escapeHtml(statusText(f))}</td>
            </tr>`).join('');
        mailSubHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">📨 ${t.panel_mail_subdomains_title}</h2>`
            + `<p style="font-family: sans-serif; font-size: 13px; color: #475569; line-height: 1.5;">${escapeHtml(fillN(t.mailsub_intro, { names: ms.ctNames, checked: ms.checked }))}</p>`
            + (ms.found.length
                ? `<table border="1" cellpadding="6" cellspacing="0" style="width: 100%; border-collapse: collapse; border: 1px solid #e2e8f0; font-family: sans-serif; font-size: 12.5px; text-align: left;">
                    <tr style="background-color: #312e81; color: #ffffff;">
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.mailsub_col_name}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.mailsub_col_mail}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.mailsub_col_policy}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.mailsub_col_status}</th>
                    </tr>${rows}</table>`
                : `<p style="font-family: sans-serif; font-size: 13px; color: #64748b;">${escapeHtml(t.mailsub_none)}</p>`);
    }

    // Anexo: registros de corrección listos para copiar (remediation.js). Solo se
    // incluye cuando «Plan de remediación» está activado en Ajustes.
    const includeRemediation = !!getSettings().showRemediationPlan;
    let remediationHtml = '';
    if (includeRemediation) {
        const remediations = buildRemediation(currentResult, String(currentDomain).toLowerCase());
        const noteText = (n) => Object.entries(n.vars || {})
            .reduce((acc, [k, v]) => acc.split(`{${k}}`).join(String(v)), t[n.key] || n.key);
        const remRows = remediations.map(r => `<tr>
            <td style="padding: 6px 8px; border: 1px solid #e2e8f0; font-family: monospace; font-size: 12px; vertical-align: top; word-break: break-all;">${r.type === 'HTTPS' ? escapeHtml(t.rem_file_label.split('{url}').join(r.host)) : escapeHtml(r.host)}</td>
            <td style="padding: 6px 8px; border: 1px solid #e2e8f0; vertical-align: top;">${escapeHtml(r.type === 'HTTPS' ? 'HTTPS' : r.type)}</td>
            <td style="padding: 6px 8px; border: 1px solid #e2e8f0; vertical-align: top;">
                <pre style="margin: 0 0 4px 0; white-space: pre-wrap; word-break: break-all; font-family: monospace; font-size: 12px; background-color: #f1f5f9; padding: 6px; border-radius: 4px;">${escapeHtml(r.value)}</pre>
                ${r.notes.map(n => `<div style="font-size: 12px; color: #475569;">${escapeHtml(noteText(n))}</div>`).join('')}
            </td>
        </tr>`).join('');
        remediationHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🛠️ ${t.report_remediation_title}</h2>`
            + (remediations.length
                ? `<p style="font-family: sans-serif; font-size: 13px; color: #475569; line-height: 1.5;">${escapeHtml(t.report_remediation_intro)}</p>`
                    + `<table border="1" cellpadding="6" cellspacing="0" style="width: 100%; border-collapse: collapse; border: 1px solid #e2e8f0; font-family: sans-serif; font-size: 12.5px; text-align: left; table-layout: fixed;">
                    <tr style="background-color: #312e81; color: #ffffff;">
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left; width: 32%;">${t.rem_col_host}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left; width: 10%;">${t.rem_col_type}</th>
                        <th style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${t.rem_col_value}</th>
                    </tr>${remRows}</table>`
                : `<p style="font-family: sans-serif; font-size: 13px; color: #64748b;">${escapeHtml(t.report_remediation_none)}</p>`);
    }

    // Pila tecnológica consolidada por áreas de negocio (techStack.js).
    const stack = buildTechStack(currentResult);
    let techStackHtml = '';
    if (stack.groups.length > 0) {
        const groupsHtml = stack.groups.map((g) => {
            const groupLabel = t[`techstack_group_${g.id}`] || g.id;
            const listItems = g.items.map((item) => {
                const srcs = item.sources.map(s => t[`techstack_src_${s}`] || s).join(', ');
                const extra = [
                    item.fips ? 'FIPS' : null,
                    item.possible ? t.label_possible : null
                ].filter(Boolean).join(' · ');
                return `<li><strong>${escapeHtml(item.name)}</strong>${extra ? ` <span style="color:#4f46e5;font-size:11px;">(${escapeHtml(extra)})</span>` : ''} <small style="color:#64748b;">[${escapeHtml(srcs)}]</small></li>`;
            }).join('');
            return `<div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 15px; margin-bottom: 10px;">`
                + `<h4 style="margin: 0 0 6px 0; font-family: sans-serif; color: #1e293b; font-size: 13.5px;">${escapeHtml(groupLabel)}</h4>`
                + `<ul style="margin: 0; padding-left: 20px; font-family: sans-serif; font-size: 12.5px; color: #334155; line-height: 1.5;">${listItems}</ul></div>`;
        }).join('');
        techStackHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🧩 ${escapeHtml(t.panel_techstack_title)}</h2>`
            + `<p style="font-family: sans-serif; font-size: 12.5px; color: #64748b; line-height: 1.5;">${escapeHtml(t.techstack_intro)}</p>`
            + groupsHtml;
    }

    // RDAP del dominio principal + herramienta DMARC detectada para el resumen ejecutivo.
    const rdapView = domainRdapView(currentResult.domainRdap, currentDomain, t, getLocale(lang));
    const rdapSummaryParts = rdapView
        ? [
            rdapView.parentNote || null,
            rdapView.registeredText || null,
            rdapView.registrar ? `${t.rdap_registrar_label}: ${rdapView.registrar}${rdapView.corporate ? ` (${t.rdap_corporate_badge})` : ''}` : null,
            rdapView.expiresText || null
        ].filter(Boolean)
        : [];
    const rdapSummaryLine = rdapSummaryParts.length
        ? `<li><strong>${escapeHtml(t.rdap_summary_label)}:</strong> ${escapeHtml(rdapSummaryParts.join(' · '))}</li>`
        : '';
    const dmarcTools = detectDmarcTools(currentResult);
    const dmarcToolsSuffix = dmarcTools.length
        ? ` <small style="color: #4f46e5;">(${escapeHtml(t.summary_dmarc_tool_label)}: ${escapeHtml(dmarcTools.join(', '))})</small>`
        : '';

    const providerDisplay = displayProvider(currentResult, t);
    // Viene del DNS del dominio auditado cuando la política no es una palabra conocida
    // (p. ej. `p=<img …>`): se escapa en el punto de uso, como todo lo externo.
    const dmarcPolicyText = escapeHtml(dmarcPolicySummary(currentResult, t));

    const mainTitle = t.report_main_title;
    const dateLabel = t.report_date_label;
    const execSummaryLabel = t.report_exec_summary;
    const authorizedServicesLabel = t.report_authorized_services;
    const priorityLabel = t.report_priority;
    const rawRecordLabel = t.report_raw_record;

    // RBL and listings counts
    const rblListingsCount = rblListedCount(currentResult.rblResults);
    const rblSummaryLabel = t.report_rbl_title;
    const rblStatusVal = rblListingsCount > 0
        ? t.report_rbl_listed.replace('{n}', rblListingsCount)
        : t.report_rbl_clean;

    // Findings and score card
    let findingsListHtml = '';
    if (currentResult.scoreCard && currentResult.scoreCard.findings) {
        findingsListHtml = currentResult.scoreCard.findings.map(f => {
            let bulletChar = 'ℹ';
            let bulletColor = '#3b82f6';
            if (f.status === 'success') {
                bulletChar = '✔';
                bulletColor = '#10b981';
            } else if (f.status === 'warning') {
                bulletChar = '⚠';
                bulletColor = '#f59e0b';
            } else if (f.status === 'error') {
                bulletChar = '✖';
                bulletColor = '#ef4444';
            }
            
            const text = resolveFindingText(t, f);

            return `
                <div style="margin-bottom: 6px; font-size: 13px; font-family: sans-serif; color: #334155; line-height: 1.4;">
                    <span style="color: ${bulletColor}; font-weight: bold; margin-right: 8px; font-size: 14px;">${bulletChar}</span>
                    ${escapeHtml(text)}
                </div>
            `;
        }).join('');
    }

    // Filtrado entrante: la capa (con el vendor), o "no aplica" si no recibe correo.
    const filtering = currentResult.scoreCard && currentResult.scoreCard.filtering;
    const filteringLine = filtering
        ? escapeHtml(filteringText(t, filtering)) + (filtering.score != null ? ` (${filtering.score}/100)` : '')
        : '—';

    // Transporte: nota propia, o "no aplica" si el dominio no recibe correo.
    const transport = currentResult.scoreCard && currentResult.scoreCard.transport;
    const transportLine = !transport
        ? '—'
        : transport.applicable
            ? `${escapeHtml(transport.grade)} (${transport.score}/100)`
            : escapeHtml(t.transport_not_applicable);

    let gradeBg = '#059669';
    const grade = currentResult.scoreCard ? currentResult.scoreCard.grade : 'F';
    const score = currentResult.scoreCard ? currentResult.scoreCard.score : 0;
    const cardClass = currentResult.scoreCard ? currentResult.scoreCard.cardClass : 'danger';
    
    if (cardClass === 'warning') {
        gradeBg = '#d97706';
    } else if (cardClass === 'danger') {
        gradeBg = '#dc2626';
    } else {
        gradeBg = '#059669';
    }

    // Dynamic RBL checks html
    let rblHtml = '';
    if (currentResult.rblResults && currentResult.rblResults.length > 0) {
        rblHtml = `
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🛡️ ${t.panel_reputation_title}</h2>
            <div style="margin-top: 15px;">
                ${currentResult.rblResults.map(mxRes => {
                    const checkLines = mxRes.checks ? mxRes.checks.map(check => {
                        const status = rblCheckStatus(check);
                        let statusBadge;
                        if (status === 'listed') {
                            statusBadge = `<span style="background-color: #fee2e2; color: #b91c1c; font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: sans-serif;">${t.rbl_badge_listed}</span>`;
                        } else if (status === 'error') {
                            statusBadge = `<span style="background-color: #fef3c7; color: #b45309; font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: sans-serif;">${t.rbl_badge_inconclusive}</span>`;
                        } else {
                            statusBadge = `<span style="background-color: #d1fae5; color: #065f46; font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-family: sans-serif;">${t.rbl_badge_clean}</span>`;
                        }
                        return `
                            <tr style="border-bottom: 1px solid #f1f5f9;">
                                <td style="padding: 8px; color: #475569; font-family: sans-serif; font-size: 13px; text-align: left;">${escapeHtml(check.rbl)}</td>
                                <td style="padding: 8px; text-align: right; font-family: sans-serif;">${statusBadge}</td>
                            </tr>
                        `;
                    }).join('') : '';
                    return `
                        <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-bottom: 15px;">
                            <div style="font-weight: bold; color: #1e293b; font-size: 14px; font-family: sans-serif; margin-bottom: 8px; text-align: left;">
                                MX: <span style="color: #6366f1;">${escapeHtml(mxRes.host)}</span> ${mxRes.ip ? `(${escapeHtml(mxRes.ip)})` : ''}
                            </div>
                            <table border="0" cellpadding="0" cellspacing="0" style="width: 100%; border-collapse: collapse;">
                                ${checkLines}
                            </table>
                        </div>
                    `;
                }).join('')}
            </div>
        `;
    }

    // Advanced DNS HTML
    let advDnsHtml = `<h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🌐 6. ${t.panel_advanced_dns_title}</h2>`;
    
    // MTA-STS
    advDnsHtml += `<div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-top: 15px; text-align: left;">`;
    // Mismo estado que el panel (mtaStsState): una política en testing o que no se ha
    // descargado a propósito no se presenta como "inválida".
    const mtaView = MTA_STS_STATE_VIEW[mtaStsState(currentResult)];
    const mtaStsStatusColor = mtaView.color;
    const mtaStsStatusLabel = t[mtaView.key];
    advDnsHtml += `<h4 style="margin-top: 0; margin-bottom: 10px; font-family: sans-serif; color: #1e293b;">${t.adv_mta_sts_title || 'MTA-STS'} - <span style="color: ${mtaStsStatusColor}; font-size: 13px;">${mtaStsStatusLabel}</span></h4>`;
    if (currentResult.mtaSts) {
        const policy = currentResult.mtaSts.policy || {};
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.adv_mta_sts_id || 'ID'}:</strong> ${escapeHtml(currentResult.mtaSts.id || '—')}</p>`;
        advDnsHtml += `<div style="background-color: #f1f5f9; border-radius: 4px; padding: 10px; font-family: monospace; font-size: 12px; border: 1px solid #e2e8f0; word-break: break-all; margin-bottom: 8px;">${escapeHtml(currentResult.mtaSts.record)}</div>`;
        if (policy.url) {
            advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.adv_mta_sts_policy_url || 'Policy URL'}:</strong> ${escapeHtml(policy.url)}</p>`;
        }
        if (policy.httpStatus != null) {
            advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.adv_mta_sts_policy_http || 'HTTP'}:</strong> ${escapeHtml(String(policy.httpStatus))}</p>`;
        }
        if (policy.mode) {
            advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.adv_mta_sts_policy_mode || 'Mode'}:</strong> ${escapeHtml(policy.mode)}</p>`;
        }
        if (policy.error) {
            advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0; color: #dc2626;"><strong>${t.adv_mta_sts_policy_error || 'Fetch error'}:</strong> ${escapeHtml(policy.error)}</p>`;
        }
    } else {
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; color: #64748b; margin: 0;">${t.adv_mta_sts_desc || 'Sin política estricta de transporte.'}</p>`;
    }
    advDnsHtml += `</div>`;

    // TLS-RPT
    advDnsHtml += `<div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-top: 15px; text-align: left;">`;
    advDnsHtml += `<h4 style="margin-top: 0; margin-bottom: 10px; font-family: sans-serif; color: #1e293b;">${t.adv_tls_rpt_title || 'TLS-RPT'} - <span style="color: ${currentResult.tlsRpt ? '#059669' : '#64748b'}; font-size: 13px;">${currentResult.tlsRpt ? (t.adv_tls_rpt_configured || 'Configurado') : (t.adv_tls_rpt_not_configured || 'No configurado')}</span></h4>`;
    if (currentResult.tlsRpt) {
        advDnsHtml += `<div style="background-color: #f1f5f9; border-radius: 4px; padding: 10px; font-family: monospace; font-size: 12px; border: 1px solid #e2e8f0; word-break: break-all; margin-bottom: 10px;">${escapeHtml(currentResult.tlsRpt.record)}</div>`;
        if (currentResult.tlsrptReporters && currentResult.tlsrptReporters.length > 0) {
            currentResult.tlsrptReporters.forEach(r => {
                advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.adv_tls_rpt_dest || 'Destino'}:</strong> ${escapeHtml(r.uri)}${r.reporter ? ` (${t.adv_tls_rpt_reporter || 'Reporter'}: ${escapeHtml(r.reporter)})` : ''}</p>`;
            });
        }
    } else {
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; color: #64748b; margin: 0;">${t.adv_tls_rpt_desc || 'No hay reportes de TLS.'}</p>`;
    }
    advDnsHtml += `</div>`;

    // NS Provider
    advDnsHtml += `<div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-top: 15px; text-align: left;">`;
    advDnsHtml += `<h4 style="margin-top: 0; margin-bottom: 10px; font-family: sans-serif; color: #1e293b;">${t.adv_ns_title || 'Nameservers (NS)'}</h4>`;
    if (currentResult.nsProvider) {
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.report_provider_label}:</strong> ${escapeHtml(currentResult.nsProvider.name)}</p>`;
        if (currentResult.nsProvider.hint) {
            advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0; color: #4f46e5;"><strong>${t.adv_ns_hint || 'Hint'}:</strong> ${escapeHtml(currentResult.nsProvider.hint)}</p>`;
        }
        if (currentResult.nsRecords && currentResult.nsRecords.length > 0) {
            advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0 0 5px 0;"><strong>${t.adv_ns_servers || 'Servidores'}:</strong> <span style="font-family: monospace;">${escapeHtml(currentResult.nsRecords.join(', '))}</span></p>`;
        }
    } else if (currentResult.nsRecords && currentResult.nsRecords.length > 0) {
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; margin: 0;"><strong>${t.adv_ns_servers || 'Servidores'}:</strong> <span style="font-family: monospace;">${escapeHtml(currentResult.nsRecords.join(', '))}</span></p>`;
    } else {
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; color: #64748b; margin: 0;">—</p>`;
    }
    advDnsHtml += `</div>`;

    // TXT Verifications
    advDnsHtml += `<div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-top: 15px; text-align: left;">`;
    advDnsHtml += `<h4 style="margin-top: 0; margin-bottom: 10px; font-family: sans-serif; color: #1e293b;">${t.adv_txt_title || 'Verificaciones TXT'}</h4>`;
    if (currentResult.txtVerifications && currentResult.txtVerifications.length > 0) {
        advDnsHtml += `<table border="1" cellpadding="8" cellspacing="0" style="width: 100%; border-collapse: collapse; border: 1px solid #e2e8f0; font-family: sans-serif; font-size: 13px; text-align: left;">
            <tr style="background-color: #f1f5f9;">
                <th style="padding: 8px; border: 1px solid #e2e8f0;">${t.report_col_name}</th>
                <th style="padding: 8px; border: 1px solid #e2e8f0;">${t.report_col_category}</th>
                <th style="padding: 8px; border: 1px solid #e2e8f0;">${t.report_col_record}</th>
            </tr>`;
        for (const v of currentResult.txtVerifications) {
            advDnsHtml += `<tr>
                <td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold;">${escapeHtml(v.name)}</td>
                <td style="padding: 8px; border: 1px solid #e2e8f0; color: ${['seg', 'ices'].includes(v.category) ? '#8b5cf6' : '#64748b'}; text-transform: uppercase; font-size: 11px;">${escapeHtml(t.category_defaults[v.category] || v.category)}</td>
                <td style="padding: 8px; border: 1px solid #e2e8f0; font-family: monospace; word-break: break-all;">${escapeHtml(v.record)}</td>
            </tr>`;
        }
        advDnsHtml += `</table>`;
    } else {
        advDnsHtml += `<p style="font-family: sans-serif; font-size: 13px; color: #64748b; margin: 0;">${t.adv_txt_none || 'No hay verificaciones'}</p>`;
    }
    advDnsHtml += `</div>`;

    const advBox = (title, statusLabel, statusColor, bodyHtml) => {
        const statusSpan = statusLabel ? ` - <span style="color: ${statusColor}; font-size: 13px;">${statusLabel}</span>` : '';
        return `<div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-top: 15px; text-align: left;">`
            + `<h4 style="margin-top: 0; margin-bottom: 10px; font-family: sans-serif; color: #1e293b;">${title}${statusSpan}</h4>`
            + bodyHtml + `</div>`;
    };
    const advText = (txt, color = '#475569') => `<p style="font-family: sans-serif; font-size: 13px; color: ${color}; margin: 0 0 5px 0;">${txt}</p>`;

    // DNSSEC
    const dnssec = currentResult.dnssec;
    if (dnssec) {
        const status = dnssecState(dnssec);
        const view = {
            validated: [t.adv_dnssec_signed, '#059669', advText(t.adv_dnssec_signed_desc) + (dnssec.ad ? advText(t.adv_dnssec_validated, '#059669') : '')],
            unvalidated: [t.adv_dnssec_unvalidated, '#d97706', advText(t.adv_dnssec_unvalidated_desc, '#b45309')],
            unsigned: [t.adv_dnssec_unsigned, '#64748b', advText(t.adv_dnssec_desc, '#64748b')]
        }[status];
        advDnsHtml += advBox(t.adv_dnssec_title, view[0], view[1], view[2]);
    }

    // DANE / TLSA
    const dane = currentResult.daneRecords || {};
    const daneHosts = Object.keys(dane).filter(h => Array.isArray(dane[h]) && dane[h].length > 0);
    advDnsHtml += advBox(
        t.adv_dane_title,
        daneHosts.length ? t.adv_dane_configured : t.adv_dane_not_configured,
        daneHosts.length ? '#059669' : '#64748b',
        daneHosts.length
            ? daneHosts.map(h => {
                const info = daneHostView(h, dane[h], currentResult, t);
                const valText = info.validationText ? ` — <span style="color:${info.validated ? '#059669' : '#d97706'};">${escapeHtml(info.validationText)}</span>` : '';
                const summaries = info.decoded.map(d => `<code>${escapeHtml(d.summary)}</code>: <code>${escapeHtml(d.raw)}</code>`).join('<br>');
                return advText(`<strong>${escapeHtml(h)}</strong> (${dane[h].length} TLSA)${valText}<br>${summaries}`);
            }).join('')
            : advText(t.adv_dane_none, '#64748b')
    );

    // SRV
    const srv = currentResult.srvRecords || {};
    const srvKeys = Object.keys(srv).filter(k => srv[k] && srv[k].length > 0);
    advDnsHtml += advBox(
        t.adv_srv_title,
        null,
        null,
        srvKeys.length
            ? srvKeys.map(k => srv[k].map(r => advText(`<strong>${escapeHtml(k)}</strong>: ${escapeHtml(r.target || '')}:${escapeHtml(String(r.port || ''))}`)).join('')).join('')
            : advText(t.adv_srv_none, '#64748b')
    );

    // Tabla DMARC. Todo valor sale del DNS del dominio auditado y se escapa: antes p, sp y
    // pct iban crudos, y un registro con marcado (`p=<img src=…>`) lo inyectaba en el
    // PDF, en el .doc y en Google Docs.
    let dmarcDetailsHtml = '';
    if (currentResult.dmarcParsed) {
        const d = currentResult.dmarcParsed;
        const ev = currentResult.dmarcEval;
        const policyColor = (v) => (v === 'reject' ? '#dc2626' : v === 'quarantine' ? '#d97706' : '#2563eb');
        const row = (label, valueHtml, color) => `
                                <tr>
                                    <td style="width: 180px; font-weight: bold; color: #475569;">${label}:</td>
                                    <td style="${color ? `font-weight: bold; color: ${color}; text-transform: uppercase;` : ''}">${valueHtml}</td>
                                </tr>`;
        const rows = [row(t.dmarc_policy_p, escapeHtml(d.p || 'none'), policyColor(d.p))];
        if (d.sp) rows.push(row(t.dmarc_policy_sp, escapeHtml(d.sp), policyColor(d.sp)));
        if (d.np) rows.push(row(t.dmarc_policy_np, escapeHtml(d.np), policyColor(d.np)));
        if (d.t) rows.push(row(t.dmarc_policy_t, escapeHtml(d.t === 'y' ? t.dmarc_testing_yes : t.dmarc_testing_no)));
        if (d.psd) rows.push(row(t.dmarc_policy_psd, escapeHtml(d.psd)));
        if (d.pct) rows.push(row(t.dmarc_policy_pct, `${escapeHtml(d.pct)}% <span style="color: #64748b; font-size: 11px;">(${escapeHtml(t.dmarc_tag_removed_badge)})</span>`));
        if (d.adkim) rows.push(row(t.dmarc_alignment_dkim, escapeHtml(d.adkim === 's' ? t.strict_label : t.relaxed_label)));
        if (d.aspf) rows.push(row(t.dmarc_alignment_spf, escapeHtml(d.aspf === 's' ? t.strict_label : t.relaxed_label)));
        if (ev) {
            const applied = ev.processing === 'full' ? ev.effective.floor : 'none';
            rows.push(row(t.dmarc_applicable_label, escapeHtml(dmarcPolicySummary(currentResult, t)), policyColor(applied)));
        }
        if (currentResult.dmarcOrgDomain && currentResult.dmarcOrgDomain !== String(currentDomain).toLowerCase()) {
            rows.push(row(t.dmarc_org_domain_label, `<code>${escapeHtml(currentResult.dmarcOrgDomain)}</code>`));
        }
        dmarcDetailsHtml = `
                        <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-bottom: 15px; text-align: left;">
                            <h4 style="margin-top: 0; margin-bottom: 10px; font-family: sans-serif; color: #1e293b; font-size: 14px;">${t.report_dmarc_config_analyzed}</h4>
                            <table border="0" cellpadding="6" cellspacing="0" style="width: 100%; font-family: sans-serif; font-size: 13px; text-align: left;">
                                ${rows.join('')}
                            </table>
                        </div>`;
    }

    // v5.4: ataques más probables (con la tarjeta de suplantación delante) e inicio de
    // sesión. Los mismos textos que los paneles (viewmodel).
    const H2 = 'color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;';
    const TONE = { danger: ['#dc2626', '#fef2f2'], warning: ['#b45309', '#fffbeb'], success: ['#047857', '#ecfdf5'] };
    const spoof = spoofingView(currentResult, currentDomain, t);
    const spoofHtml = spoof
        ? `<div style="font-family: sans-serif; font-size: 13px; color: #334155; line-height: 1.5; background-color: ${TONE[spoof.tone][1]}; border-left: 3px solid ${TONE[spoof.tone][0]}; padding: 10px 12px; border-radius: 6px; margin-bottom: 12px;">`
            + `<div style="font-size: 11px; text-transform: uppercase; color: #64748b;">${escapeHtml(t.spoof_card_label)}</div>`
            + `<strong style="color: ${TONE[spoof.tone][0]};">${escapeHtml(spoof.title)}</strong>`
            + `<p style="margin: 6px 0 4px;">${escapeHtml(spoof.text)}${spoof.example ? ` ${escapeHtml(spoof.example)}` : ''}</p>`
            + (spoof.limit ? `<p style="margin: 0 0 4px;"><strong>${escapeHtml(t.spoof_limit_label)}:</strong> ${escapeHtml(spoof.limit)}</p>` : '')
            + (spoof.fix ? `<p style="margin: 0;"><strong>${escapeHtml(t.spoof_fix_label)}:</strong> ${escapeHtml(spoof.fix)}</p>` : '')
            + `</div>`
        : '';
    const attacks = attacksView(currentResult, currentDomain, t, getLocale(lang));
    const attackItems = attacks.items.map(a => `<li style="margin-bottom: 10px;"><span style="color: ${TONE[a.tone][0]}; font-weight: 700;">[${escapeHtml(a.levelText)}]</span> <strong>${escapeHtml(a.title)}</strong><br>${escapeHtml(a.text)}<br><small style="color: #64748b;">${escapeHtml(t.attacks_evidence)}: ${escapeHtml(a.evidence.join(' · '))}</small></li>`).join('');
    const attacksHtml = `<h2 style="${H2}">🎯 ${escapeHtml(t.panel_attacks_title)}</h2>`
        + `<p style="font-family: sans-serif; font-size: 12.5px; color: #64748b; line-height: 1.5;">${escapeHtml(t.attacks_intro)}</p>`
        + spoofHtml
        + (attackItems
            ? `<ul style="font-family: sans-serif; font-size: 13px; color: #334155; line-height: 1.5; padding-left: 20px;">${attackItems}</ul>`
            : `<p style="font-family: sans-serif; font-size: 13px; color: #64748b;">${escapeHtml(t.attacks_none)}</p>`)
        + (attacks.pending ? `<p style="font-family: sans-serif; font-size: 12px; color: #b45309; font-style: italic;">⚠ ${escapeHtml(t.attacks_pending_lookalikes)}</p>` : '');
    const idv = identityView(currentResult.identity, t, currentResult.mailHosting && currentResult.mailHosting.platform);
    const identityHtml = idv
        ? `<h2 style="${H2}">🔑 ${escapeHtml(t.identity_label)}</h2>`
            + `<ul style="background-color: #f8fafc; border: 1px solid #e2e8f0; padding: 15px 15px 15px 35px; border-radius: 8px; font-family: sans-serif; font-size: 13px;">`
            + `<li><strong>${escapeHtml(idv.value)}</strong>${idv.detail ? `<br><small style="color: #64748b;">${escapeHtml(idv.detail)}</small>` : ''}</li>`
            + idv.notes.map(n => `<li><small style="color: #64748b;">${escapeHtml(n)}</small></li>`).join('')
            + (idv.hints.length ? `<li><strong>${escapeHtml(t.identity_dns_hint_label)}:</strong> ${escapeHtml(idv.hints.join(' · '))}</li>` : '')
            + `</ul>`
        : '';

    return `
        <div style="font-family: Arial, sans-serif; color: #1e293b; max-width: 800px; margin: 0 auto; line-height: 1.5; text-align: left;">
            <p style="font-size: 22px; font-weight: bold; margin: 0 0 15px 0;">${currentDomain}</p>
            <!-- Header Banner -->
            <div style="background-color: #1e1b4b; background: linear-gradient(135deg, #1e1b4b 0%, #312e81 100%); padding: 30px; border-radius: 12px; color: #ffffff; margin-bottom: 30px; text-align: left;">
                <h1 style="margin: 0; font-size: 26px; font-weight: 700; font-family: sans-serif; letter-spacing: -0.5px;">${mainTitle}</h1>
                <p style="margin: 5px 0 0 0; color: #c7d2fe; font-size: 14px; font-family: sans-serif;">${dateLabel}: ${d} | ${t.report_domain_label}: <strong style="color: #ffffff;">${escapeHtml(currentDomain)}</strong></p>
            </div>
            ${state.pendingBackground ? `<p style="background-color: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 10px 12px; color: #b45309; font-family: sans-serif; font-size: 12.5px; margin-bottom: 20px;">⚠ ${escapeHtml(t.export_bg_pending_warn)}</p>` : ''}
            
            <!-- Security Score Card Table -->
            <table border="0" cellpadding="0" cellspacing="0" style="width: 100%; background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 12px; margin-bottom: 30px; padding: 20px; text-align: left;">
                <tr>
                    <td style="width: 100px; vertical-align: middle; text-align: center; padding-right: 20px;">
                        <div style="background-color: ${gradeBg}; width: 80px; height: 80px; border-radius: 40px; display: inline-block; text-align: center; color: #ffffff; font-family: sans-serif;">
                            <div style="font-size: 28px; font-weight: 800; margin-top: 14px; line-height: 1;">${grade}</div>
                            <div style="font-size: 11px; font-weight: 600; opacity: 0.95; margin-top: 2px;">${score}/100</div>
                        </div>
                    </td>
                    <td style="vertical-align: top; padding-left: 10px; text-align: left;">
                        <h3 style="margin: 0 0 6px 0; color: #1e293b; font-size: 17px; font-weight: 700; font-family: sans-serif;">${t.score_title_panel}</h3>
                        <p style="margin: 0 0 12px 0; color: #64748b; font-size: 13px; font-family: sans-serif;">${t.score_desc_panel}</p>
                        ${findingsListHtml}
                    </td>
                </tr>
            </table>

            <!-- Executive Summary -->
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">📋 ${execSummaryLabel}</h2>
            <ul style="padding-left: 20px; font-family: sans-serif; font-size: 13.5px; color: #334155; line-height: 1.6; text-align: left;">
                <li><strong>${t.score_title_panel}:</strong> <span style="background-color: ${gradeBg}; color: #ffffff; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-size: 13px; display: inline-block; text-align: center;">${grade}</span> (${score}/100) — ${t.posture_label}: ${escapeHtml(postureText(t, currentResult.scoreCard && currentResult.scoreCard.posture))}</li>
                <li><strong>${t.report_benchmark_label}:</strong> ${escapeHtml(benchmarkText(t, grade))}</li>
                <li><strong>${t.score_cat_filtering}:</strong> ${filteringLine}</li>
                <li><strong>${t.transport_chip_label}:</strong> ${transportLine}</li>
                <li><strong>${t.summary_provider}:</strong> ${escapeHtml(providerDisplay)} <br><small style="color: #64748b;">(${escapeHtml(formatProviderSource(currentResult.providerSource, t))})</small></li>
                ${mh ? `<li><strong>${t.summary_mail_hosting}:</strong> ${escapeHtml(displayMailHosting(mh, t))}</li>` : ''}
                ${rdapSummaryLine}
                <li><strong>${t.summary_dmarc}:</strong> ${dmarcPolicyText}${dmarcToolsSuffix}</li>
                <li><strong>${authorizedServicesLabel}:</strong> ${currentResult.spfServices.length} ${currentResult.spfServices.length === 1 ? (t.detected_singular || t.detected_plural) : t.detected_plural}</li>
                ${awarenessSummaryLine}
                ${lookalikeSummaryLine}
                ${mailSubSummaryLine}
                <li><strong>${rblSummaryLabel}:</strong> ${rblStatusVal}</li>
            </ul>

            ${attacksHtml}

            ${methodHtml}

            ${mailHostingHtml}
            ${identityHtml}
            ${segHtml}
            ${servicesHtml}
            ${awarenessHtml}
            ${lookalikeHtml}
            ${mailSubHtml}

            <!-- MX Records Section -->
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">✉️ 1. ${t.panel_mx_title}</h2>
            <table border="1" cellpadding="8" cellspacing="0" style="width: 100%; border-collapse: collapse; border: 1px solid #e2e8f0; font-family: sans-serif; font-size: 13px; margin-top: 10px; text-align: left;">
                <tr style="background-color: #312e81; color: #ffffff;">
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left; width: 80px;">${priorityLabel}</th>
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left;">Host</th>
                </tr>
                ${currentResult.mxRecords.length > 0 ? currentResult.mxRecords.map(mx => {
                    const net = mxNetworkView(mx.host, currentResult);
                    const ipLines = net.ips.map(i => {
                        const asnParts = [i.asn ? `AS${i.asn}` : null, i.asName, i.country ? `(${i.country})` : null].filter(Boolean);
                        return `${i.ip}${asnParts.length ? ` · ${asnParts.join(' ')}` : ''}`;
                    });
                    const mxId = identifyMX(mx.host, currentDomain, currentResult.dmarcOrgDomain || null);
                    const flags = [
                        formatTtl(mx.ttl) ? `TTL ${formatTtl(mx.ttl)}` : null,
                        mxId.fips ? 'FIPS' : null,
                        mxId.type === 'verification' ? (mxId.vendor ? `${mxId.vendor} · ${t.mx_verification_label}` : t.mx_verification_label) : null,
                        net.cname ? `CNAME → ${net.cname}` : null,
                        net.unresolved ? t.mx_unresolved_badge : null,
                        net.hasPrivateIp ? t.mx_private_ip_badge : null
                    ].filter(Boolean);
                    const detailHtml = ipLines.length || flags.length
                        ? `<br><small style="color: #64748b; font-family: monospace;">${escapeHtml(ipLines.join(', '))}${flags.length ? `${ipLines.length ? ' · ' : ''}<span style="color:#b45309;">${escapeHtml(flags.join(' · '))}</span>` : ''}</small>`
                        : '';
                    return `
                    <tr>
                        <td style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${escapeHtml(String(mx.priority))}</td>
                        <td style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${escapeHtml(mx.host)}${detailHtml}</td>
                    </tr>`;
                }).join('') : `<tr><td colspan="2" style="padding: 8px; border: 1px solid #e2e8f0; text-align: center; color: #64748b; font-style: italic;">${t.no_mx_records}</td></tr>`}
            </table>

            <!-- SPF Records Section -->
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">⚙️ 2. ${t.panel_spf_title}</h2>
            <p style="font-family: sans-serif; font-size: 13px; color: #475569; margin-bottom: 8px; text-align: left;"><strong>${rawRecordLabel}:</strong>${formatTtl(currentResult.spfData && currentResult.spfData.ttl) ? ` <span style="color:#64748b;font-size:12px;">(TTL ${escapeHtml(formatTtl(currentResult.spfData.ttl))})</span>` : ''}</p>
            <div style="background-color: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; font-family: monospace; font-size: 12.5px; color: #1e293b; margin-bottom: 15px; word-break: break-all; text-align: left;">
                ${escapeHtml(currentResult.spfRaw) || t.no_spf_record}
            </div>
            ${currentResult.spfLookups !== undefined ? `
                <p style="font-family: sans-serif; font-size: 13px; color: #475569; text-align: left;">
                    <strong>${t.report_dns_lookups}:</strong>
                    <span style="color: ${currentResult.spfLookups > 10 ? '#dc2626' : currentResult.spfLookups > 7 ? '#d97706' : '#059669'}; font-weight: bold;">${currentResult.spfLookups}/10</span>
                </p>
            ` : ''}
            ${currentResult.spfTree ? `
                <p style="font-family: sans-serif; font-size: 13px; color: #475569; font-weight: bold; margin: 10px 0 4px 0; text-align: left;">${t.panel_spf_tree_title}:</p>
                <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; text-align: left;">${renderSpfTreeLight(currentResult.spfTree, t)}</div>
            ` : ''}
            
            <table border="1" cellpadding="8" cellspacing="0" style="width: 100%; border-collapse: collapse; border: 1px solid #e2e8f0; font-family: sans-serif; font-size: 13px; margin-top: 10px; text-align: left;">
                <tr style="background-color: #312e81; color: #ffffff;">
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left; width: 60px;">${t.spf_header_prefix}</th>
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left; width: 90px;">${t.spf_header_type}</th>
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left;">${t.spf_header_value}</th>
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left; width: 80px;">${t.spf_header_result || 'Resultado'}</th>
                    <th style="padding: 10px; border: 1px solid #e2e8f0; font-weight: bold; text-align: left;">${t.spf_header_service}</th>
                </tr>
                ${currentResult.spfEntries.map(e => {
                    const svc = identifySPFService(e.value, currentDomain);
                    let svcName = '—';
                    if (svc) {
                        const localizedCatLabel = getCategoryLabel(svc, lang);
                        svcName = `${svc.name} (${localizedCatLabel})`;
                    } else if (e.type === 'v') {
                        svcName = t.spf_version;
                    } else if (e.type === 'all') {
                        svcName = t.spf_default_policy;
                    }

                    const SPF_RESULT_COLOR = { pass: '#059669', fail: '#dc2626', softfail: '#d97706', neutral: '#475569' };
                    const spfRes = spfQualifierResult(e.qualifier);
                    let resultText = spfRes.text;
                    let resultColor = SPF_RESULT_COLOR[spfRes.kind];

                    if (e.type === 'v' || e.type === 'exp') { resultText = ''; }
                    if (e.type === 'unknown') { resultText = 'PermError'; resultColor = '#dc2626'; }
                    if (e.type === 'all' && e.qualifier === '-') { resultText = 'Fail'; resultColor = '#dc2626'; }
                    if (e.type === 'all' && e.qualifier === '~') { resultText = 'SoftFail'; resultColor = '#d97706'; }

                    return `
                        <tr>
                            <td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; text-align: center;">${escapeHtml(e.qualifier || '')}</td>
                            <td style="padding: 8px; border: 1px solid #e2e8f0; font-family: monospace; text-align: left;">${escapeHtml(e.type)}</td>
                            <td style="padding: 8px; border: 1px solid #e2e8f0; font-family: monospace; word-break: break-all; text-align: left;">${escapeHtml(e.value || '—')}</td>
                            <td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; color: ${resultColor}; text-align: left;">${escapeHtml(resultText)}</td>
                            <td style="padding: 8px; border: 1px solid #e2e8f0; text-align: left;">${escapeHtml(svcName)}</td>
                        </tr>
                    `;
                }).join('')}
            </table>

            <!-- DMARC Records Section -->
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🎯 3. ${t.panel_dmarc_title}</h2>
            <p style="font-family: sans-serif; font-size: 13px; color: #475569; margin-bottom: 8px; text-align: left;"><strong>${rawRecordLabel}:</strong>${formatTtl(currentResult.dmarcData && currentResult.dmarcData.ttl) ? ` <span style="color:#64748b;font-size:12px;">(TTL ${escapeHtml(formatTtl(currentResult.dmarcData.ttl))})</span>` : ''}</p>
            <div style="background-color: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; font-family: monospace; font-size: 12.5px; color: #1e293b; margin-bottom: 15px; word-break: break-all; text-align: left;">
                ${escapeHtml(currentResult.dmarcRaw) || t.no_dmarc_record}
            </div>

            <!-- Parsed DMARC Details Grid -->
            ${dmarcDetailsHtml}

            <p style="font-family: sans-serif; font-size: 13.5px; color: #334155; font-weight: bold; margin-bottom: 5px; text-align: left;">${t.panel_dmarc_reporting_title}</p>
            <ul style="padding-left: 20px; font-family: sans-serif; font-size: 13px; color: #475569; line-height: 1.5; text-align: left;">
                ${currentResult.dmarcRua.length > 0 ? currentResult.dmarcRua.map(r => {
                    const reporter = identifyDMARCReporter(r);
                    const reporterSuffix = reporter ? ` <strong style="color: #4f46e5;">(${t.tool_label}: ${escapeHtml(reporter)})</strong>` : '';
                    return `<li><strong>RUA (${t.dmarc_aggregate}):</strong> <code>${escapeHtml(r)}</code>${reporterSuffix}</li>`;
                }).join('') : ''}
                ${currentResult.dmarcRuf.length > 0 ? currentResult.dmarcRuf.map(r => {
                    const reporter = identifyDMARCReporter(r);
                    const reporterSuffix = reporter ? ` <strong style="color: #4f46e5;">(${t.tool_label}: ${escapeHtml(reporter)})</strong>` : '';
                    return `<li><strong>RUF (${t.dmarc_forensic}):</strong> <code>${escapeHtml(r)}</code>${reporterSuffix}</li>`;
                }).join('') : ''}
                ${currentResult.dmarcRua.length === 0 && currentResult.dmarcRuf.length === 0 ? `<li>${t.no_dmarc_reporting}</li>` : ''}
            </ul>
            ${(currentResult.dmarcExternalAuth && currentResult.dmarcExternalAuth.length > 0) ? `
                <p style="font-family: sans-serif; font-size: 13.5px; color: #334155; font-weight: bold; margin: 12px 0 5px 0; text-align: left;">${t.report_dmarc_ext_auth_title}</p>
                <ul style="padding-left: 20px; font-family: sans-serif; font-size: 13px; color: #475569; line-height: 1.5; text-align: left;">
                    ${currentResult.dmarcExternalAuth.map(a => {
                        const label = a.authorized === true ? t.report_dmarc_ext_authorized : a.authorized === false ? t.report_dmarc_ext_unauthorized : t.report_dmarc_ext_unknown;
                        const color = a.authorized === true ? '#059669' : a.authorized === false ? '#dc2626' : '#64748b';
                        return `<li><code>${escapeHtml(a.destDomain)}</code>: <strong style="color: ${color};">${label}</strong></li>`;
                    }).join('')}
                </ul>
            ` : ''}

            <!-- DKIM Records Section -->
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🔑 4. ${t.panel_dkim_title}</h2>
            <div style="margin-top: 15px; text-align: left;">
                ${currentResult.dkimRecords && currentResult.dkimRecords.records && currentResult.dkimRecords.records.length > 0 ? 
                    currentResult.dkimRecords.records.map(dkim => {
                        const details = dkimDetailsView(dkim, t);
                        const meta = details.bitsLabel ? `${details.algorithmLabel} (${details.bitsLabel})` : details.algorithmLabel;
                        const statusColor = details.statusTone === 'danger' ? '#dc2626' : details.statusTone === 'warning' ? '#d97706' : '#059669';
                        return `
                        <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-bottom: 15px; text-align: left;">
                            <div style="font-weight: bold; color: #1e293b; font-size: 13.5px; font-family: sans-serif; margin-bottom: 6px; text-align: left;">
                                Selector: <span style="color: #4f46e5;">${escapeHtml(dkim.selector)}</span>
                                <span style="font-size: 11px; color: #475569; font-weight: 600; margin-left: 8px;">[${escapeHtml(meta)}]</span>
                                <span style="font-size: 11px; color: ${statusColor}; font-weight: 700; margin-left: 6px;">${escapeHtml(details.statusLabel)}</span>
                            </div>
                            ${details.cname ? `<div style="font-family: sans-serif; font-size: 12px; color: #475569; margin-bottom: 6px;">${escapeHtml(t.dkim_cname_label)}: <code>${escapeHtml(details.cname)}</code></div>` : ''}
                            <div style="background-color: #f1f5f9; border-radius: 4px; padding: 10px; font-family: monospace; font-size: 12px; color: #334155; word-break: break-all; border: 1px solid #e2e8f0; text-align: left;">
                                ${escapeHtml(dkim.record)}
                            </div>
                        </div>
                    `;
                    }).join('') : 
                    `<p style="color: #64748b; font-style: italic; font-family: sans-serif; font-size: 13px; text-align: left;">${t.no_dkim_records}</p>`
                }
            </div>

            <!-- BIMI Section -->
            <h2 style="color: #1e3a8a; margin-top: 25px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-family: sans-serif;">🖼️ 5. ${t.panel_bimi_title}</h2>
            <div style="margin-top: 15px; text-align: left;">
                ${currentResult.bimiRecord && !currentResult.bimiRecord.error && currentResult.bimiRecord.record ? `
                    <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; text-align: left;">
                        <div style="font-weight: bold; color: #16a34a; font-size: 13.5px; font-family: sans-serif; margin-bottom: 6px; text-align: left;">
                            ${t.bimi_record_found}
                        </div>
                        <div style="background-color: #f1f5f9; border-radius: 4px; padding: 10px; font-family: monospace; font-size: 12px; color: #334155; word-break: break-all; border: 1px solid #e2e8f0; text-align: left;">
                            ${escapeHtml(currentResult.bimiRecord.record)}
                        </div>
                        <p style="font-family: sans-serif; font-size: 12.5px; color: #475569; margin: 8px 0 0 0; text-align: left;">
                            <strong>${t.bimi_vmc_label}:</strong>
                            ${currentResult.bimiRecord.vmc
                                ? escapeHtml(currentResult.bimiRecord.vmc)
                                : `<span style="color: #d97706; font-style: italic;">${t.bimi_vmc_missing}</span>`}
                        </p>
                    </div>
                ` : `
                    <p style="color: #64748b; font-style: italic; font-family: sans-serif; font-size: 13px; text-align: left;">${t.no_bimi_record}</p>
                `}
            </div>

            <!-- Advanced DNS Section -->
            ${advDnsHtml}

            <!-- RBL Reputation Section -->
            ${rblHtml}

            <!-- Consolidated Tech Stack -->
            ${techStackHtml}

            ${remediationHtml}
            
            <!-- Footer -->
            <hr style="margin-top: 40px; border: 0; border-top: 1px solid #e2e8f0;">
            <p style="font-size: 11px; color: #94a3b8; text-align: center; font-family: sans-serif; margin-top: 15px; margin-bottom: 30px;">
                ${t.footer_text}
            </p>
        </div>
    `;
}

export async function exportToGoogle() {
    if (!state.currentDomain || !state.currentResult) return;
    return copyReportToDocs(generateReportHTML(), state.currentDomain);
}

export function exportToFile() {
    if (!state.currentDomain || !state.currentResult) return;
    const htmlContent = generateReportHTML();
    const lang = getLanguage();
    const t = translations[lang];
    const fileTitle = `${t.report_file_title_prefix} ${state.currentDomain}`;

    const docHtml = `<html xmlns:o='urn:schemas-microsoft-com:office:office' xmlns:w='urn:schemas-microsoft-com:office:word' xmlns='http://www.w3.org/TR/REC-html40'><head><meta charset='utf-8'><title>${fileTitle}</title></head><body>${htmlContent}</body></html>`;
    const blob = new Blob(['\ufeff', docHtml], { type: 'application/msword' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;

    const downloadName = `${t.report_download_prefix}${state.currentDomain}.doc`;
    link.download = downloadName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

const mdCell = (val) => String(val ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

function renderSpfTreeMarkdown(tree, t, indent = '') {
    if (!tree) return [];
    const err = tree.error ? ` [Error: ${tree.error}]` : '';
    const lines = [`${indent}- **${tree.domain}** (${tree.lookups} lookups)${err}`];
    for (const c of tree.children || []) {
        if (c.tree) {
            const branchCost = 1 + (c.tree.lookups || 0);
            lines.push(`${indent}  - \`${c.type}\` (+${branchCost} lookups):`);
            lines.push(...renderSpfTreeMarkdown(c.tree, t, `${indent}    `));
        } else {
            const flags = [
                c.void === true ? `[${t.spf_tree_void_tag || 'VOID'}]` : null,
                c.macro === true ? `[${t.spf_tree_macro_tag || 'MACRO'}]` : null
            ].filter(Boolean).join(' ');
            lines.push(`${indent}  - \`${c.type}\`: \`${c.target || ''}\`${flags ? ` ${flags}` : ''}`);
        }
    }
    return lines;
}

/**
 * Genera el informe completo de auditoría en formato Markdown (GFM), en paridad de
 * secciones y datos con generateReportHTML().
 * @returns {string}
 */
export function generateReportMarkdown() {
    if (!state.currentResult || !state.currentDomain) return '';
    const { currentResult, currentDomain } = state;
    const lang = getLanguage();
    const t = translations[lang];
    const locale = getLocale(lang);
    const d = (currentResult.scannedAt ? new Date(currentResult.scannedAt) : new Date()).toLocaleDateString(locale);
    const sc = currentResult.scoreCard || { score: 0, grade: 'F', findings: [], posture: { key: 'unknown' } };
    const lines = [];
    const noteText = (n) => Object.entries(n.vars || {})
        .reduce((acc, [k, v]) => acc.split(`{${k}}`).join(String(v)), t[n.key] || n.key);
    const ttlSuffix = (ttl) => (formatTtl(ttl) ? ` *(TTL ${formatTtl(ttl)})*` : '');

    lines.push(`# ${t.report_main_title} — ${currentDomain}`, '');
    lines.push(`- **${t.report_domain_label}:** ${currentDomain}`);
    lines.push(`- **${t.report_date_label}:** ${d}`);
    lines.push(`- **${t.score_title_panel}:** **${sc.grade}** (${sc.score}/100) — ${t.posture_label}: ${postureText(t, sc.posture)}`);
    lines.push(`- **${t.report_benchmark_label}:** ${benchmarkText(t, sc.grade)}`);
    lines.push(`- **${t.score_cat_filtering}:** ${filteringText(t, sc.filtering)}${sc.filtering && sc.filtering.score != null ? ` (${sc.filtering.score}/100)` : ''}`);
    lines.push(`- **${t.transport_chip_label}:** ${sc.transport ? (sc.transport.applicable ? `${sc.transport.grade} (${sc.transport.score}/100)` : t.transport_not_applicable) : t.score_unevaluable}`);
    lines.push(`- **${t.summary_provider}:** ${displayProvider(currentResult, t)} (${formatProviderSource(currentResult.providerSource, t)})`);
    const dmarcToolsMd = detectDmarcTools(currentResult);
    lines.push(`- **${t.summary_dmarc}:** ${dmarcPolicySummary(currentResult, t)}${dmarcToolsMd.length ? ` *(${t.summary_dmarc_tool_label}: ${dmarcToolsMd.join(', ')})*` : ''}`);
    if (currentResult.mailHosting) {
        lines.push(`- **${t.summary_mail_hosting}:** ${displayMailHosting(currentResult.mailHosting, t)}`);
    }
    const rdapViewMd = domainRdapView(currentResult.domainRdap, currentDomain, t, locale);
    if (rdapViewMd) {
        const rdapParts = [
            rdapViewMd.parentNote || null,
            rdapViewMd.registeredText || null,
            rdapViewMd.registrar ? `${t.rdap_registrar_label}: ${rdapViewMd.registrar}${rdapViewMd.corporate ? ` (${t.rdap_corporate_badge})` : ''}` : null,
            rdapViewMd.expiresText || null
        ].filter(Boolean);
        if (rdapParts.length) lines.push(`- **${t.rdap_summary_label}:** ${rdapParts.join(' · ')}`);
    }
    if (currentResult.spfServices) {
        const svcCount = currentResult.spfServices.length;
        lines.push(`- **${t.report_authorized_services}:** ${svcCount} ${svcCount === 1 ? (t.detected_singular || t.detected_plural) : t.detected_plural}`);
    }
    if (state.pendingBackground) {
        lines.push('', `> ⚠ ${t.export_bg_pending_warn}`);
    }

    if (sc.findings && sc.findings.length > 0) {
        lines.push('', `## ${t.score_desc_panel}`, '');
        const iconMap = { success: '✅', warning: '⚠️', error: '❌', info: 'ℹ️' };
        for (const f of sc.findings) {
            lines.push(`- ${iconMap[f.status] || '•'} ${resolveFindingText(t, f)}`);
        }
    }

    const formula = scoreFormula(t, sc, locale);
    if (formula) {
        lines.push('', `## ${t.method_report_title}`, '');
        if (t.method_what_body) lines.push(t.method_what_body, '');
        if (formula.formula) lines.push(`\`${formula.formula}\``, '');
        if (formula.cap) lines.push(`> ${t.method_this_cap} ${formula.cap}`, '');
        lines.push(`**${formula.final}** — ${gradeMeaning(t, sc.grade)}`);
    }

    // Posibles ataques (con la tarjeta de suplantación)
    lines.push('', `## ${t.panel_attacks_title}`, '', `> ${t.attacks_intro}`, '');
    const spoof = spoofingView(currentResult, currentDomain, t);
    if (spoof) {
        lines.push(`**${t.spoof_card_label}** ${spoof.title}`, '', spoof.example ? `${spoof.text} ${spoof.example}` : spoof.text);
        const extra = [
            spoof.limit ? `- **${t.spoof_limit_label}:** ${spoof.limit}` : null,
            spoof.fix ? `- **${t.spoof_fix_label}:** ${spoof.fix}` : null
        ].filter(Boolean);
        if (extra.length) lines.push('', ...extra);
        lines.push('');
    }
    const attacks = attacksView(currentResult, currentDomain, t, locale);
    if (attacks.items.length) {
        attacks.items.forEach((a, i) => {
            lines.push(`${i + 1}. **[${a.levelText}] ${a.title}** — ${a.text}`, `   *${t.attacks_evidence}: ${a.evidence.join(' · ')}*`);
        });
    } else {
        lines.push(t.attacks_none);
    }
    if (attacks.pending) lines.push('', `> ⚠ ${t.attacks_pending_lookalikes}`);

    // Hospedaje del correo
    const mh = currentResult.mailHosting;
    if (mh) {
        const evidence = mailHostingEvidence(mh, t).map(e => `${e.label}: ${e.value}`).join(' · ');
        const conf = mh.kind === 'undetermined'
            ? ''
            : ` (${t.confidence_label}: ${t[`awareness_level_${mh.level}`] || mh.level} ${Math.round(mh.confidence * 100)}%)`;
        lines.push('', `## ${t.panel_mail_hosting_label}`, '');
        lines.push(`- **${t.inbound_filter_label}:** ${displayInboundFilter(currentResult, t)}`);
        lines.push(`- **${t.mailbox_platform_label}:** ${mailHostingPlatform(mh, t)}${mh.tenant ? ` (${t.mh_tenant_label}: ${mh.tenant})` : ''}`);
        if (mh.entraTenant) lines.push(`  - **${t.mh_entra_label}:** ${entraTenantText(mh, t)}`);
        lines.push(`- **${t.panel_mail_hosting_label}:** ${displayMailHosting(mh, t)}${conf} — ${mailHostingDetail(mh, t)}`);
        if (evidence) lines.push(`  - *${t.evidence}: ${evidence}*`);
        for (const n of mailHostingNotes(mh, t)) lines.push(`- ⚠ ${n}`);
    }

    // Inicio de sesión (Identidad)
    const idv = identityView(currentResult.identity, t, mh && mh.platform);
    if (idv) {
        lines.push('', `## ${t.identity_label}`, '', `- **${idv.value}**${idv.detail ? ` — ${idv.detail}` : ''}`);
        for (const n of idv.notes) lines.push(`- ${n}`);
        if (idv.hints.length) lines.push(`- **${t.identity_dns_hint_label}:** ${idv.hints.join(' · ')}`);
    }

    // Capas de seguridad (SEG / ICES)
    lines.push('', `## ${t.panel_security_title}`, '');
    const formatLayerMd = (entry, label, inconclusiveLabel) => {
        const isInc = typeof entry.score === 'number' && entry.score < 0.5;
        const lvl = t[`awareness_level_${entry.level}`] || entry.level || '';
        const pct = typeof entry.score === 'number' ? ` ${Math.round(entry.score * 100)}%` : '';
        const confStr = lvl ? ` (${t.confidence_label}: ${lvl}${pct})` : '';
        const ev = Array.isArray(entry.evidence) && entry.evidence.length
            ? entry.evidence.map(e => `${t[`seg_signal_${e.signal}`] || e.signal}: ${e.value}`).join(' · ')
            : (entry.source || '');
        const out = [`- **${isInc ? inconclusiveLabel : label}:** ${entry.name}${confStr}`];
        if (ev) out.push(`  - *${t.evidence}: ${ev}*`);
        if (isInc) out.push(`  - ⚠ ${t.seg_low_confidence_note}`);
        if (entry.unconfirmed) out.push(`  - ⚠ ${t.seg_unconfirmed_mx}`);
        return out;
    };
    if ((currentResult.segList && currentResult.segList.length) || (currentResult.icesList && currentResult.icesList.length)) {
        for (const seg of currentResult.segList || []) lines.push(...formatLayerMd(seg, t.report_seg_label, t.seg_inconclusive));
        for (const ices of currentResult.icesList || []) lines.push(...formatLayerMd(ices, t.ices_detected, t.ices_inconclusive));
    } else {
        lines.push(`${t.no_seg_ices_detected}. ${t.no_seg_ices_detail}`);
        if (t.ices_api_blindspot) lines.push('', `*${t.ices_api_blindspot}*`);
    }

    // Servicios terceros autorizados en SPF
    if (currentResult.spfServices && currentResult.spfServices.length > 0) {
        lines.push('', `## ${t.report_services_title}`, '');
        for (const svc of currentResult.spfServices) {
            const desc = serviceDescription(t, svc);
            lines.push(`- **${svc.name}** (${getCategoryLabel(svc, lang)}) — ${desc} (${t.report_spf_rule}: \`${svc.raw}\`)`);
        }
    }

    // 1. MX
    lines.push('', `## 1. ${t.panel_mx_title}`, '');
    if (currentResult.mxRecords && currentResult.mxRecords.length > 0) {
        lines.push(`| ${mdCell(t.report_priority_label)} | Host | IPs / ASN | Flags |`, '| --- | --- | --- | --- |');
        for (const mx of currentResult.mxRecords) {
            const net = mxNetworkView(mx.host, currentResult);
            const ipsStr = net.ips.map(i => {
                const asn = [i.asn ? `AS${i.asn}` : null, i.asName, i.country ? `(${i.country})` : null].filter(Boolean).join(' ');
                return asn ? `${i.ip} (${asn})` : i.ip;
            }).join(', ') || '—';
            const mxId = identifyMX(mx.host, currentDomain, currentResult.dmarcOrgDomain || null);
            const flags = [
                formatTtl(mx.ttl) ? `TTL ${formatTtl(mx.ttl)}` : null,
                mxId.fips ? 'FIPS' : null,
                mxId.type === 'verification' ? (mxId.vendor ? `${mxId.vendor} · ${t.mx_verification_label}` : t.mx_verification_label) : null,
                net.cname ? `CNAME → ${net.cname}` : null,
                net.unresolved ? t.mx_unresolved_badge : null,
                net.hasPrivateIp ? t.mx_private_ip_badge : null
            ].filter(Boolean).join(' · ') || '—';
            lines.push(`| ${mdCell(mx.priority)} | \`${mdCell(mx.host)}\` | ${mdCell(ipsStr)} | ${mdCell(flags)} |`);
        }
    } else {
        lines.push(t.no_mx_records);
    }

    // 2. SPF
    lines.push('', `## 2. ${t.panel_spf_title}${ttlSuffix(currentResult.spfData && currentResult.spfData.ttl)}`, '');
    lines.push('```text', currentResult.spfRaw || t.no_spf_record, '```');
    if (currentResult.spfLookups !== undefined) {
        lines.push('', `**${t.report_dns_lookups}:** ${currentResult.spfLookups}/10`);
    }
    if (currentResult.spfEntries && currentResult.spfEntries.length > 0) {
        lines.push('', `| ${mdCell(t.spf_header_prefix)} | ${mdCell(t.spf_header_type)} | ${mdCell(t.spf_header_value)} | ${mdCell(t.spf_header_result || 'Result')} | ${mdCell(t.spf_header_service)} |`, '| --- | --- | --- | --- | --- |');
        for (const e of currentResult.spfEntries) {
            const svc = identifySPFService(e.value, currentDomain);
            const svcName = svc ? `${svc.name} (${getCategoryLabel(svc, lang)})` : (e.type === 'v' ? t.spf_version : e.type === 'all' ? t.spf_default_policy : '—');
            const spfRes = spfQualifierResult(e.qualifier);
            let resTxt = spfRes.text;
            if (e.type === 'v' || e.type === 'exp') resTxt = '';
            if (e.type === 'unknown') resTxt = 'PermError';
            if (e.type === 'all' && e.qualifier === '-') resTxt = 'Fail';
            if (e.type === 'all' && e.qualifier === '~') resTxt = 'SoftFail';
            lines.push(`| ${mdCell(e.qualifier || '')} | \`${mdCell(e.type)}\` | \`${mdCell(e.value || '—')}\` | ${mdCell(resTxt)} | ${mdCell(svcName)} |`);
        }
    }
    if (currentResult.spfTree && currentResult.spfTree.record) {
        lines.push('', `### ${t.panel_spf_tree_title}`, '', ...renderSpfTreeMarkdown(currentResult.spfTree, t));
    }

    // 3. DMARC
    lines.push('', `## 3. ${t.panel_dmarc_title}${ttlSuffix(currentResult.dmarcData && currentResult.dmarcData.ttl)}`, '');
    lines.push('```text', currentResult.dmarcRaw || t.no_dmarc_record, '```');
    if (currentResult.dmarcParsed) {
        const dRec = currentResult.dmarcParsed;
        lines.push('', `- **${t.dmarc_policy_p}:** ${dRec.p || 'none'}`);
        if (dRec.sp) lines.push(`- **${t.dmarc_policy_sp}:** ${dRec.sp}`);
        if (dRec.np) lines.push(`- **${t.dmarc_policy_np}:** ${dRec.np}`);
        if (dRec.t) lines.push(`- **${t.dmarc_policy_t}:** ${dRec.t === 'y' ? t.dmarc_testing_yes : t.dmarc_testing_no}`);
        if (dRec.psd) lines.push(`- **${t.dmarc_policy_psd}:** ${dRec.psd}`);
        if (dRec.pct) lines.push(`- **${t.dmarc_policy_pct}:** ${dRec.pct}% (${t.dmarc_tag_removed_badge})`);
        if (dRec.adkim) lines.push(`- **${t.dmarc_alignment_dkim}:** ${dRec.adkim === 's' ? t.strict_label : t.relaxed_label}`);
        if (dRec.aspf) lines.push(`- **${t.dmarc_alignment_spf}:** ${dRec.aspf === 's' ? t.strict_label : t.relaxed_label}`);
        lines.push(`- **${t.dmarc_applicable_label}:** ${dmarcPolicySummary(currentResult, t)}`);
        if (currentResult.dmarcOrgDomain && currentResult.dmarcOrgDomain !== String(currentDomain).toLowerCase()) {
            lines.push(`- **${t.dmarc_org_domain_label}:** \`${currentResult.dmarcOrgDomain}\``);
        }
    }
    lines.push('', `### ${t.panel_dmarc_reporting_title}`, '');
    if ((currentResult.dmarcRua && currentResult.dmarcRua.length) || (currentResult.dmarcRuf && currentResult.dmarcRuf.length)) {
        for (const r of currentResult.dmarcRua || []) {
            const rep = identifyDMARCReporter(r);
            lines.push(`- RUA: \`${r}\`${rep ? ` **(${t.tool_label}: ${rep})**` : ''}`);
        }
        for (const r of currentResult.dmarcRuf || []) {
            const rep = identifyDMARCReporter(r);
            lines.push(`- RUF: \`${r}\`${rep ? ` **(${t.tool_label}: ${rep})**` : ''}`);
        }
    } else {
        lines.push(t.no_dmarc_reporting);
    }
    if (currentResult.dmarcExternalAuth && currentResult.dmarcExternalAuth.length > 0) {
        lines.push('', `#### ${t.report_dmarc_ext_auth_title}`, '');
        for (const a of currentResult.dmarcExternalAuth) {
            const label = a.authorized === true ? t.report_dmarc_ext_authorized : a.authorized === false ? t.report_dmarc_ext_unauthorized : t.report_dmarc_ext_unknown;
            lines.push(`- \`${a.destDomain}\`: **${label}**`);
        }
    }

    // 4. DKIM
    lines.push('', `## 4. ${t.panel_dkim_title}`, '');
    const dkimRecs = (currentResult.dkimRecords && currentResult.dkimRecords.records) || [];
    if (dkimRecs.length > 0) {
        for (const dkim of dkimRecs) {
            const details = dkimDetailsView(dkim, t);
            const meta = details.bitsLabel ? `${details.algorithmLabel} (${details.bitsLabel})` : details.algorithmLabel;
            const dkimTtl = formatTtl(dkim.ttl) ? ` · TTL ${formatTtl(dkim.ttl)}` : '';
            lines.push(`- **${dkim.selector}** — ${meta} · **${details.statusLabel}**${dkimTtl}${details.cname ? ` · CNAME → \`${details.cname}\`` : ''}`);
            lines.push('', '```text', dkim.record, '```', '');
        }
    } else {
        lines.push(t.no_dkim_records);
    }

    // 5. BIMI
    lines.push('', `## 5. ${t.panel_bimi_title}${ttlSuffix(currentResult.bimiRecord && currentResult.bimiRecord.ttl)}`, '');
    if (currentResult.bimiRecord && !currentResult.bimiRecord.error && currentResult.bimiRecord.record) {
        lines.push('```text', currentResult.bimiRecord.record, '```');
        lines.push(`- **${t.bimi_vmc_label}:** ${currentResult.bimiRecord.vmc || t.bimi_vmc_missing}`);
    } else {
        lines.push(t.no_bimi_record);
    }

    // 6. Advanced DNS
    lines.push('', `## 6. ${t.panel_advanced_dns_title}`, '');
    const mtaView = MTA_STS_STATE_VIEW[mtaStsState(currentResult)];
    lines.push(`- **${t.adv_mta_sts_title}:** ${t[mtaView.key]}${ttlSuffix(currentResult.mtaSts && currentResult.mtaSts.ttl)}`);
    if (currentResult.mtaSts) {
        if (currentResult.mtaSts.id) lines.push(`  - **${t.adv_mta_sts_id}:** \`${currentResult.mtaSts.id}\``);
        lines.push(`  - \`${currentResult.mtaSts.record}\``);
        const pol = currentResult.mtaSts.policy || {};
        if (pol.url) lines.push(`  - **${t.adv_mta_sts_policy_url}:** ${pol.url}`);
        if (pol.mode) lines.push(`  - **${t.adv_mta_sts_policy_mode}:** \`${pol.mode}\``);
        if (pol.error) lines.push(`  - **${t.adv_mta_sts_policy_error}:** ${pol.error}`);
    }
    const tlsStatus = !currentResult.tlsRpt
        ? t.adv_tls_rpt_not_configured
        : currentResult.tlsRpt.multiple
            ? t.adv_tls_rpt_multiple
            : t.adv_tls_rpt_configured;
    lines.push(`- **${t.adv_tls_rpt_title}:** ${tlsStatus}${ttlSuffix(currentResult.tlsRpt && currentResult.tlsRpt.ttl)}`);
    if (currentResult.tlsRpt) {
        lines.push(`  - \`${currentResult.tlsRpt.record}\``);
        for (const r of currentResult.tlsrptReporters || []) {
            lines.push(`  - **${t.adv_tls_rpt_dest}:** \`${r.uri}\`${r.reporter ? ` (${r.reporter})` : ''}`);
        }
    }
    if (currentResult.nsProvider || (currentResult.nsRecords && currentResult.nsRecords.length > 0)) {
        lines.push(`- **${t.adv_ns_title}:** ${currentResult.nsProvider ? currentResult.nsProvider.name : '—'}`);
        if (currentResult.nsProvider && currentResult.nsProvider.hint) lines.push(`  - *${currentResult.nsProvider.hint}*`);
        if (currentResult.nsRecords && currentResult.nsRecords.length > 0) {
            lines.push(`  - **${t.adv_ns_servers}:** \`${currentResult.nsRecords.join('`, `')}\``);
        }
    }
    if (currentResult.dnssec) {
        const dStatus = dnssecState(currentResult.dnssec);
        const dLabel = dStatus === 'validated' ? t.adv_dnssec_signed : dStatus === 'unvalidated' ? t.adv_dnssec_unvalidated : t.adv_dnssec_unsigned;
        lines.push(`- **${t.adv_dnssec_title}:** ${dLabel}`);
    }
    const dane = currentResult.daneRecords || {};
    const daneHosts = Object.keys(dane).filter(h => Array.isArray(dane[h]) && dane[h].length > 0);
    if (daneHosts.length > 0) {
        lines.push(`- **${t.adv_dane_title}:** ${t.adv_dane_configured}`);
        for (const h of daneHosts) {
            const info = daneHostView(h, dane[h], currentResult, t);
            const valNote = info.validationText ? ` (${info.validationText})` : '';
            for (const item of info.decoded) {
                lines.push(`  - \`${h}\`${valNote}: ${item.summary} — \`${item.raw}\``);
            }
        }
    } else {
        lines.push(`- **${t.adv_dane_title}:** ${t.adv_dane_not_configured}`);
    }
    const srv = currentResult.srvRecords || {};
    const srvKeys = Object.keys(srv).filter(k => srv[k] && srv[k].length > 0);
    if (srvKeys.length > 0) {
        lines.push(`- **${t.adv_srv_title}:**`);
        for (const k of srvKeys) {
            for (const r of srv[k]) lines.push(`  - \`${k}\`: \`${r.target || ''}:${r.port || ''}\``);
        }
    }
    if (currentResult.txtVerifications && currentResult.txtVerifications.length > 0) {
        lines.push('', `### ${t.adv_txt_title}`, '');
        lines.push(`| ${mdCell(t.report_col_name)} | ${mdCell(t.report_col_category)} | ${mdCell(t.report_col_record)} |`, '| --- | --- | --- |');
        for (const v of currentResult.txtVerifications) {
            lines.push(`| **${mdCell(v.name)}** | ${mdCell(t.category_defaults[v.category] || v.category)} | \`${mdCell(v.record)}\` |`);
        }
    }

    // RBL
    if (currentResult.rblResults && currentResult.rblResults.length > 0) {
        const listed = rblListedCount(currentResult.rblResults);
        lines.push('', `## ${t.panel_reputation_title}`, '');
        lines.push(`- **${t.report_rbl_title}:** ${listed > 0 ? t.report_rbl_listed.split('{n}').join(String(listed)) : t.report_rbl_clean}`);
        for (const mxRes of currentResult.rblResults) {
            if (!mxRes.checks || !mxRes.checks.length) continue;
            const summary = mxRes.checks.map(c => {
                const st = rblCheckStatus(c);
                const badge = st === 'listed' ? t.rbl_badge_listed : st === 'error' ? t.rbl_badge_inconclusive : t.rbl_badge_clean;
                return `${c.rbl}: ${badge}`;
            }).join(' · ');
            lines.push(`  - \`${mxRes.host}\`${mxRes.ip ? ` (${mxRes.ip})` : ''}: ${summary}`);
        }
    }

    // Awareness
    if (currentResult.awarenessResult) {
        const ar = currentResult.awarenessResult;
        lines.push('', `## ${t.panel_awareness_title}`, '');
        if (ar.detectedVendors && ar.detectedVendors.length > 0) {
            for (const v of ar.detectedVendors) {
                const lvl = t[`awareness_level_${v.level}`] || v.level;
                const ev = (v.evidence || []).map(e => `${t[`awareness_signal_${e.signal}`] || e.signal}: ${e.value}`).join(' · ');
                lines.push(`- **${v.displayName}** — ${lvl} (${Math.round(v.score * 100)}%)`);
                if (ev) lines.push(`  - *${t.awareness_evidence_label}: ${ev}*`);
                const vNote = vendorNote(v, t);
                if (vNote) lines.push(`  - ${t.awareness_vendor_notes}: ${vNote}`);
            }
        } else {
            lines.push(t.awareness_no_vendors);
        }
        if (ar.indirectSignals && ar.indirectSignals.length > 0) {
            lines.push('', `### ${t.awareness_indirect_title}`, '', t.awareness_indirect_desc, '');
            for (const v of ar.indirectSignals) {
                const ev = (v.evidence || []).map(e => `${t[`awareness_signal_${e.signal}`] || e.signal}: ${e.value}`).join(' · ');
                lines.push(`- **${v.displayName}** — ${ev}`);
            }
        }
        if (ar.spfPermError) lines.push('', `> ⚠ **SPF PermError:** ${t.awareness_spf_perm_error}`);
        if (ar.dnsIncomplete) lines.push('', `> ⚠ ${(t.awareness_dns_incomplete || '').split('{n}').join(String(ar.dnsFailedQueries || 0))}`);
        if (t.awareness_blind_spot_ms) lines.push('', `> **${t.awareness_blind_spot}:** ${t.awareness_blind_spot_ms}`);
    }

    // Lookalikes
    const lk = currentResult.lookalikeResult;
    if (lk && Array.isArray(lk.found) && lk.found.length > 0) {
        lines.push('', `## ${t.panel_lookalike_title}`, '');
        lines.push(t.lookalike_intro.split('{checked}').join(String(lk.checked)), '');
        for (const a of lookalikeAlerts(lk.found, t, locale)) {
            lines.push(`> ⚠ **${a.title}** ${a.text}`, '');
        }
        const risk = new Map(lk.found.map(f => [f, lookalikeRiskView(f, t, locale)]));
        const sorted = lk.found.map((f, i) => [f, i])
            .sort(([a, i], [b, j]) => (RISK_RANK[risk.get(a).level] - RISK_RANK[risk.get(b).level]) || (i - j))
            .map(([f]) => f);
        lines.push(
            `| ${mdCell(t.lookalike_col_domain)} | ${mdCell(t.lookalike_col_technique)} | ${mdCell(t.lookalike_col_mx)} | ${mdCell(t.lookalike_col_risk)} | ${mdCell(t.lookalike_col_age)} | ${mdCell(t.lookalike_col_cert)} |`,
            '| --- | --- | --- | --- | --- | --- |'
        );
        for (const f of sorted) {
            const rv = risk.get(f);
            const riskCell = rv.reasons.length ? `**${rv.text}** (${rv.reasons.join(' · ')})` : `**${rv.text}**`;
            const ageV = lookalikeAgeView(f, t, locale);
            const certV = lookalikeCertView(f, t, locale);
            const certStr = certV ? `${certV.text}${f.cert && f.cert.issuer ? ` · ${f.cert.issuer}` : ''}` : '—';
            lines.push(`| \`${mdCell(f.domain)}\` | ${mdCell(t[`lookalike_technique_${f.technique}`] || f.technique)} | \`${mdCell(f.mx[0] || '—')}\` | ${mdCell(riskCell)} | ${mdCell(ageV ? ageV.text : '—')} | ${mdCell(certStr)} |`);
        }
    }

    // Mail Subdomains
    const ms = currentResult.mailSubdomains;
    if (ms && Array.isArray(ms.found) && ms.found.length > 0) {
        lines.push('', `## ${t.panel_mail_subdomains_title}`, '');
        lines.push(`| ${mdCell(t.mailsub_col_name)} | ${mdCell(t.mailsub_col_mail)} | ${mdCell(t.mailsub_col_policy)} | ${mdCell(t.mailsub_col_status)} |`, '| --- | --- | --- | --- |');
        const fillN = (text, vars) => Object.entries(vars).reduce((acc, [k, v]) => acc.split(`{${k}}`).join(String(v)), String(text || ''));
        for (const f of ms.found) {
            const mail = [f.sends ? t.mailsub_sends : null, f.receives ? t.mailsub_receives : null].filter(Boolean).join(' · ') || '—';
            const extra = [
                f.spfServices?.length ? `SPF: ${f.spfServices.join(', ')}` : null,
                f.cname ? `CNAME → ${f.cname}${f.takeoverProvider ? ` (${f.takeoverProvider})` : ''}` : null
            ].filter(Boolean).join(' · ');
            const hasMail = Boolean(f.sends || f.receives);
            const statusBase = !hasMail ? '' : f.spoofable === null ? t.mailsub_unknown : f.spoofable ? t.mailsub_spoofable : t.mailsub_protected;
            const tkText = f.danglingCname
                ? (f.takeoverProvider ? fillN(t.mailsub_takeover_provider, { provider: f.takeoverProvider }) : t.mailsub_dangling_cname)
                : f.takeoverState === 'wildcard_saas'
                    ? fillN(t.mailsub_wildcard_saas, { provider: f.takeoverProvider || 'SaaS' })
                    : '';
            const status = [statusBase, tkText].filter(Boolean).join(' · ') || '—';
            lines.push(`| \`${mdCell(f.name)}\` | ${mdCell(extra ? `${mail} (${extra})` : mail)} | ${mdCell(f.policy || '—')} | ${mdCell(status)} |`);
        }
    }

    // Consolidated Tech Stack
    const stackMd = buildTechStack(currentResult);
    if (stackMd.groups.length > 0) {
        lines.push('', `## ${t.panel_techstack_title}`, '', t.techstack_intro, '');
        for (const g of stackMd.groups) {
            lines.push(`### ${t[`techstack_group_${g.id}`] || g.id}`, '');
            for (const item of g.items) {
                const srcs = item.sources.map(s => t[`techstack_src_${s}`] || s).join(', ');
                const extra = [item.fips ? 'FIPS' : null, item.possible ? t.label_possible : null].filter(Boolean).join(' · ');
                lines.push(`- **${item.name}**${extra ? ` (${extra})` : ''} — *${srcs}*`);
            }
            lines.push('');
        }
    }

    // Remediation Annex (solo si está activado en Ajustes)
    if (getSettings().showRemediationPlan) {
        const remediations = buildRemediation(currentResult, String(currentDomain).toLowerCase());
        lines.push('', `## ${t.report_remediation_title}`, '');
        if (remediations.length > 0) {
            lines.push(t.report_remediation_intro, '');
            for (const r of remediations) {
                lines.push(`### \`${r.host}\` (${r.type})`, '', '```text', r.value, '```');
                for (const n of r.notes || []) lines.push(`- ${noteText(n)}`);
                lines.push('');
            }
        } else {
            lines.push(t.report_remediation_none, '');
        }
    }

    return `${lines.join('\n')}\n`;
}

/**
 * Genera una instantánea JSON estructurada del resultado de la auditoría y su pila tecnológica.
 * Incluye `remediations` cuando el Plan de remediación está activado en Ajustes.
 * @returns {string}
 */
export function generateReportJSON() {
    if (!state.currentResult || !state.currentDomain) return '';
    const { currentResult, currentDomain } = state;
    const includeRemediation = !!getSettings().showRemediationPlan;
    const payload = {
        schemaVersion: '1.0',
        tool: 'Email Security Checker',
        domain: currentDomain,
        scannedAt: currentResult.scannedAt || new Date().toISOString(),
        pendingBackground: Boolean(state.pendingBackground),
        scoreCard: currentResult.scoreCard || null,
        techStack: buildTechStack(currentResult),
        ...(includeRemediation ? { remediations: buildRemediation(currentResult, String(currentDomain).toLowerCase()) } : {}),
        result: currentResult
    };
    return `${JSON.stringify(payload, null, 2)}\n`;
}

export function exportToJSON() {
    if (!state.currentDomain || !state.currentResult) return;
    const jsonContent = generateReportJSON();
    const lang = getLanguage();
    const t = translations[lang];
    const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${t.report_download_prefix}${state.currentDomain}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

export function exportToMarkdown() {
    if (!state.currentDomain || !state.currentResult) return;
    const mdContent = generateReportMarkdown();
    const lang = getLanguage();
    const t = translations[lang];
    const blob = new Blob([mdContent], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${t.report_download_prefix}${state.currentDomain}.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

export function exportToPDF() {
    if (!state.currentDomain || !state.currentResult) {
        window.print();
        return;
    }

    const lang = getLanguage();
    const t = translations[lang];
    const fileTitle = `${t.pdf_doc_title} ${state.currentDomain}`;

    // Se imprime el MISMO informe que Word/Google Docs (generateReportHTML) dentro
    // de un iframe oculto, en vez de window.print() de la vista viva. Así los tres
    // formatos comparten una única fuente de contenido y no divergen.
    const reportHtml = generateReportHTML();
    const iframe = document.createElement('iframe');
    iframe.setAttribute('aria-hidden', 'true');
    iframe.style.cssText = 'position:fixed; right:0; bottom:0; width:0; height:0; border:0;';
    document.body.appendChild(iframe);

    const cleanup = () => {
        if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
    };

    // El esqueleto se escribe SIN interpolar nada: el idioma y el título (que lleva el
    // dominio auditado) se ponen después por API del DOM, donde son texto y no HTML.
    // Así ningún dato del dominio analizado llega a document.write.
    const doc = iframe.contentWindow.document;
    doc.open();
    doc.write('<!DOCTYPE html><html><head><meta charset="utf-8">'
        + '<style>@page { margin: 16mm; } body { margin: 0; }</style>'
        + '</head><body></body></html>');
    doc.close();
    doc.documentElement.lang = lang;
    doc.title = fileTitle;
    // reportHtml es el informe que genera esta misma app: todos los valores externos
    // que contiene pasan por escapeHtml en generateReportHTML() (render.dom.test.js lo
    // comprueba con un registro DMARC con marcado en cada etiqueta).
    doc.body.innerHTML = reportHtml;

    const printFrame = () => {
        try {
            iframe.contentWindow.focus();
            iframe.contentWindow.print();
        } catch (err) {
            console.error('PDF print failed, falling back to window.print()', err);
            window.print();
        }
        // Retira el iframe tras dar tiempo al diálogo de impresión.
        iframe.contentWindow.addEventListener('afterprint', cleanup);
        setTimeout(cleanup, 60000);
    };

    // Espera a que el iframe cargue su contenido antes de imprimir.
    if (iframe.contentWindow.document.readyState === 'complete') {
        setTimeout(printFrame, 100);
    } else {
        iframe.addEventListener('load', () => setTimeout(printFrame, 100));
    }
}
