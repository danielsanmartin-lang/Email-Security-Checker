// attacks.js
// "¿Cómo atacaría alguien a esta organización?" Motor de reglas puro (sin red ni idioma).
//
// Junta lo que ya se sabe del dominio —DMARC, dominios parecidos, quién gestiona el inicio
// de sesión, dónde están los buzones y qué servicios verifican el dominio— y lo traduce en
// los ataques que mejor encajan, cada uno con la prueba en la que se apoya. Son reglas
// fijas: el mismo resultado da siempre la misma lista.
//
// Lo que NO es: una observación de ataques reales. Se deduce de la huella pública, y un
// token de verificación TXT puede ser el resto de un servicio que ya no se usa. Por eso
// los señuelos por servicio nunca pasan de "media".
import { assessLookalikeRisk } from './lookalike.js';

/**
 * ¿Se puede enviar correo haciéndose pasar por el dominio? Lo decide la política DMARC
 * EFECTIVA (dmarc.js), no la que se lee en la etiqueta p.
 *
 * @returns {{ state: 'unknown'|'missing'|'invalid'|'monitor'|'partial'|'quarantine'|'subdomains_sp'|'subdomains_np'|'protected', level: 'high'|'medium'|'low'|'unknown', pct?: number }}
 */
export function assessSpoofing(result) {
    if (!result || result.dmarcUnavailable) return { state: 'unknown', level: 'unknown' };
    // Varios registros DMARC en el propio nombre: los receptores los descartan todos.
    if (result.dmarcData && result.dmarcData.multiple && (result.dmarcSource || 'author') === 'author') {
        return { state: 'invalid', level: 'high' };
    }
    const ev = result.dmarcEval;
    if (!ev) return { state: 'missing', level: 'high' };
    if (ev.processing !== 'full') return { state: 'invalid', level: 'high' };
    if (ev.effective.floor === 'none') return { state: 'monitor', level: 'high' };
    if (ev.effective.partialPct != null) return { state: 'partial', level: 'medium', pct: ev.effective.partialPct };
    if (ev.effective.floor === 'quarantine') return { state: 'quarantine', level: 'medium' };
    if (ev.orgLevel && ev.policies.sp.floor === 'none') return { state: 'subdomains_sp', level: 'medium' };
    if (ev.orgLevel && ev.policies.np.floor === 'none') return { state: 'subdomains_np', level: 'medium' };
    return { state: 'protected', level: 'low' };
}

// Proveedores de identidad con un ataque propio; el resto usa el genérico.
const IDP_ATTACK = { okta: 'idp_okta', duo: 'idp_duo', adfs: 'idp_adfs', google: 'idp_google' };

// Señuelos por servicio. `txt` es el nombre del token en KB.txt_verification; `label`, el
// que se enseña.
export const LURES = [
    { id: 'lure_document', services: [['DocuSign', 'DocuSign'], ['Adobe Acrobat Sign', 'Adobe Acrobat Sign'], ['Adobe', 'Adobe']] },
    { id: 'lure_fileshare', services: [['Dropbox', 'Dropbox'], ['Box', 'Box']] },
    { id: 'lure_atlassian', services: [['Atlassian', 'Atlassian']] },
    { id: 'lure_meeting', services: [['Zoom', 'Zoom'], ['Cisco Webex', 'Webex'], ['Cisco Webex / Control Hub (verificación de dominio)', 'Webex']] },
    { id: 'lure_collab', services: [['Slack', 'Slack'], ['Notion', 'Notion'], ['Miro', 'Miro'], ['Smartsheet', 'Smartsheet'], ['Asana', 'Asana'], ['monday.com', 'monday.com'], ['Airtable', 'Airtable'], ['Linear', 'Linear'], ['Figma', 'Figma']] },
    { id: 'lure_itsm', services: [['ServiceNow', 'ServiceNow'], ['Zendesk', 'Zendesk'], ['Freshworks', 'Freshworks'], ['Intercom', 'Intercom']] },
    { id: 'lure_hr', services: [['Workday', 'Workday']] },
    { id: 'lure_devops', services: [['GitHub', 'GitHub'], ['GitLab', 'GitLab'], ['Datadog', 'Datadog'], ['Sentry', 'Sentry'], ['PagerDuty', 'PagerDuty']] }
];

const RANK = { high: 0, medium: 1 };

function collectTreePermErrors(tree, acc = { noRecord: [], voids: [] }) {
    if (!tree || !Array.isArray(tree.children)) return acc;
    for (const child of tree.children) {
        if (child.void === true) acc.voids.push(child.target || child.type);
        if (child.tree) {
            if (child.tree.error === 'no_spf_record' && child.target) acc.noRecord.push(child.target);
            collectTreePermErrors(child.tree, acc);
        }
    }
    return acc;
}

function detectSpfPermError(result) {
    if (!result || result.spfUnavailable) return null;
    if (result.spfData && result.spfData.multiple) return { reason: 'multiple', vars: {} };
    if ((result.spfEntries || []).some(e => e.type === 'unknown')) return { reason: 'syntax', vars: {} };
    const issues = collectTreePermErrors(result.spfTree);
    if (issues.noRecord.length > 0) {
        return { reason: 'broken', vars: { targets: [...new Set(issues.noRecord)].slice(0, 3) } };
    }
    if (issues.voids.length > 2) {
        return { reason: 'voids', vars: { count: issues.voids.length } };
    }
    if (typeof result.spfLookups === 'number' && result.spfLookups > 10) {
        return { reason: 'lookups', vars: { lookups: result.spfLookups } };
    }
    return null;
}

function identityAttack(result) {
    const identity = result.identity || null;
    const platform = result.mailHosting && result.mailHosting.platform;
    const m365Idp = identity && identity.m365Idp;
    if (m365Idp) {
        const id = IDP_ATTACK[m365Idp.id] || 'idp_generic';
        return {
            id,
            level: 'high',
            vars: { idp: m365Idp.name || m365Idp.host || '', host: m365Idp.host || '' },
            evidence: [{ key: 'realm_federated', vars: { host: m365Idp.host || '' } }]
        };
    }
    // Los buzones mandan sobre un dominio «gestionado» a secas: estar dado de alta en un
    // tenant de Microsoft no implica tener allí el correo (puede ser solo Teams, Power BI…).
    if (platform === 'm365') return { id: 'm365_phish', level: 'high', vars: {}, evidence: [{ key: 'platform_m365', vars: {} }] };
    if (platform === 'google') return { id: 'google_phish', level: 'high', vars: {}, evidence: [{ key: 'platform_google', vars: {} }] };
    if (identity && identity.realm === 'managed') {
        // Correo en servidor propio o en un hosting: el tenant existe, pero no es su buzón.
        const level = platform === 'own' || platform === 'hosted' ? 'medium' : 'high';
        return { id: 'm365_phish', level, vars: {}, evidence: [{ key: 'realm_managed', vars: {} }] };
    }
    return null;
}

/**
 * Posibles ataques contra el dominio, de más a menos grave.
 *
 * @returns {{ items: Array<{ id: string, level: 'high'|'medium', vars: object, evidence: Array<{ key: string, vars: object }> }>, pendingLookalikes: boolean }}
 *          `pendingLookalikes`: la búsqueda de dominios parecidos sigue en marcha y la
 *          lista puede crecer
 */
export function assessLikelyAttacks(result) {
    const items = [];
    if (!result) return { items, pendingLookalikes: false };

    // 1. Suplantación directa del dominio.
    const spoof = assessSpoofing(result);
    if (spoof.level === 'high' || spoof.level === 'medium') {
        const sub = spoof.state === 'subdomains_sp' || spoof.state === 'subdomains_np';
        items.push({
            id: sub ? 'spoof_subdomain' : 'spoof_domain',
            level: spoof.level,
            vars: {},
            evidence: [{ key: `dmarc_${spoof.state}`, vars: spoof.pct != null ? { pct: spoof.pct } : {} }]
        });
    }

    // 1b. Bypass del filtro perimetral (SEG): MX secundario que esquiva Proofpoint/Mimecast…
    const inbound = result.inboundFilter;
    if (inbound && inbound.state === 'reinforced' && Array.isArray(inbound.bypassMx) && inbound.bypassMx.length > 0) {
        const hosts = inbound.bypassMx.slice(0, 3);
        const vendors = (inbound.segVendors && inbound.segVendors.length) ? inbound.segVendors : ['SEG'];
        items.push({
            id: 'seg_bypass',
            level: 'high',
            vars: { hosts, vendors },
            evidence: [{ key: 'seg_bypass', vars: { hosts, vendors } }]
        });
    }

    // 1c. Secuestro de subdominio confirmado (CNAME colgante con NXDOMAIN hacia un proveedor
    // reclamable conocido en TAKEOVER_PATTERNS). Se omiten delegaciones wildcard_saas y CNAMEs
    // huérfanos a hosts no reclamables (p. ej. AWS ALB o tenants internos) para evitar falsas alarmas.
    const ms = result.mailSubdomains;
    if (ms && Array.isArray(ms.found)) {
        const takeovers = ms.found.filter(f => f && f.danglingCname === true && Boolean(f.takeoverProvider));
        if (takeovers.length > 0) {
            items.push({
                id: 'subdomain_takeover',
                level: 'high',
                vars: { subdomains: takeovers.slice(0, 3).map(f => f.name) },
                evidence: [{ key: 'subdomain_takeover', vars: { n: takeovers.length, targets: takeovers.slice(0, 3).map(f => f.cname || f.name) } }]
            });
        }
        // Subdominios concretos con correo y DMARC propio en p=none (cuando el raíz sí protege).
        if (spoof.level !== 'high' && spoof.level !== 'medium') {
            const openSubs = ms.found.filter(f => f && (f.sends || f.receives) && f.spoofable === true);
            if (openSubs.length > 0) {
                items.push({
                    id: 'spoof_mail_subdomain',
                    level: 'medium',
                    vars: { subdomains: openSubs.slice(0, 3).map(f => f.name) },
                    evidence: [{ key: 'mailsub_spoofable', vars: { n: openSubs.length } }]
                });
            }
        }
    }

    // 1d. SPF roto (PermError): impide validar el SPF y degrada autenticación/entregabilidad.
    const spfPerm = detectSpfPermError(result);
    if (spfPerm) {
        items.push({
            id: 'spf_permerror',
            level: 'medium',
            vars: spfPerm.vars,
            evidence: [{ key: `spf_permerror_${spfPerm.reason}`, vars: spfPerm.vars }]
        });
    }

    // 2. Fraude desde un dominio parecido (mismo veredicto que el panel de parecidos).
    const lk = result.lookalikeResult;
    let pendingLookalikes = lk === undefined;
    if (lk && Array.isArray(lk.found)) {
        const risks = lk.found.map(f => ({ f, level: assessLookalikeRisk(f).level }));
        if (risks.some(r => r.level === 'pending')) pendingLookalikes = true;
        for (const level of ['high', 'medium']) {
            const domains = risks.filter(r => r.level === level).map(r => r.f.domain);
            if (domains.length) {
                items.push({
                    id: 'lookalike_fraud',
                    level,
                    vars: { domains: domains.slice(0, 3) },
                    evidence: [{ key: `lookalike_${level}`, vars: { n: domains.length } }]
                });
                break;
            }
        }
    }

    // 3. Robo de credenciales en la página de inicio de sesión que la organización usa.
    const idAttack = identityAttack(result);
    if (idAttack) items.push(idAttack);
    // Proveedor publicado en el DNS, si Microsoft no ha dicho ya en cuál delega.
    const identity = result.identity;
    if (identity && !identity.m365Idp) {
        const hint = (identity.dnsHints || []).find(h => h.id !== 'unknown' && h.id !== 'entra');
        if (hint) {
            items.push({
                id: 'idp_dns',
                level: 'medium',
                vars: { idp: hint.name || hint.host || '', host: hint.host || '' },
                evidence: [{ key: 'dns_idp', vars: { source: hint.source, host: hint.host || '' } }]
            });
        }
    }

    // 4. Señuelos de los servicios que verifican el dominio.
    const names = new Set((result.txtVerifications || []).map(v => v.name));
    for (const lure of LURES) {
        const labels = [...new Set(lure.services.filter(([txt]) => names.has(txt)).map(([, label]) => label))];
        if (labels.length) {
            items.push({
                id: lure.id,
                level: 'medium',
                vars: { services: labels },
                evidence: [{ key: 'txt', vars: { services: labels } }]
            });
        }
    }

    // Lo más grave arriba; a igual nivel, el orden de las reglas.
    const sorted = items.map((it, i) => [it, i])
        .sort(([a, i], [b, j]) => (RANK[a.level] - RANK[b.level]) || (i - j))
        .map(([it]) => it);
    return { items: sorted, pendingLookalikes };
}
