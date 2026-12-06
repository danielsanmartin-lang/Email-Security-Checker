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
    { id: 'lure_collab', services: [['Slack', 'Slack'], ['Notion', 'Notion'], ['Miro', 'Miro'], ['Smartsheet', 'Smartsheet']] }
];

const RANK = { high: 0, medium: 1 };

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
 * Ataques más probables contra el dominio, de más a menos grave.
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
