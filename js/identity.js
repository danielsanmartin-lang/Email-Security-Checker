// identity.js
// ¿Quién gestiona el inicio de sesión de la organización? Motor de reglas puro (sin red).
//
// Dos fuentes, de más a menos directa:
//   1. Microsoft (vía el Worker de worker/realm.js): para un dominio de Microsoft 365 dice
//      si el inicio de sesión lo resuelve Entra ID ("Managed") o si se delega en otro
//      proveedor ("Federated"), y a qué URL. Es la respuesta que Microsoft da a cualquier
//      navegador que empiece a iniciar sesión con una dirección del dominio.
//   2. El DNS del propio dominio, que a veces publica su proveedor de identidad:
//        · DirectFedAuthUrl=<url>  federación directa SAML/WS-Fed de Microsoft Entra con
//                                  otras organizaciones (invitados B2B).
//        · v=zoomadn …=<host>      dominio asociado de Zoom con su IdP.
//        · duo_sso_verification=   dominio verificado en Duo SSO.
//
// Lo que NO se puede concluir: "Managed" no significa "sin Okta". Un proveedor externo
// puede proteger otras aplicaciones, o hacer solo de MFA, sin federar Microsoft 365. Y la
// ausencia de pistas en el DNS no dice nada.
import { KB } from './knowledge.js';

const hostMatches = (host, suffix) => host === suffix || host.endsWith(`.${suffix}`);

/**
 * Reconoce el proveedor de identidad de una URL (o de un nombre de host suelto).
 * @returns {{id: string, name: string|null, host: string, tenant: string|null, selfHosted: boolean, byPath: boolean} | null}
 */
export function identifyIdp(urlOrHost) {
    if (!urlOrHost) return null;
    let host;
    let path = '/';
    try {
        const raw = String(urlOrHost).trim();
        const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
        host = u.hostname.toLowerCase().replace(/\.$/, '');
        path = u.pathname || '/';
    } catch {
        return null;
    }
    if (!host || !host.includes('.')) return null;
    for (const p of KB.identity_providers || []) {
        const suffix = (p.hosts || []).find(h => hostMatches(host, h));
        if (suffix) {
            const extra = host.slice(0, host.length - suffix.length).replace(/\.$/, '');
            const tenant = p.tenantFromHost && extra && !extra.includes('.') ? extra : null;
            return { id: p.id, name: p.name, host, tenant, selfHosted: false, byPath: false };
        }
    }
    for (const p of KB.identity_providers || []) {
        if ((p.paths || []).some(re => new RegExp(re, 'i').test(path))) {
            return { id: p.id, name: p.name, host, tenant: null, selfHosted: true, byPath: true };
        }
    }
    return { id: 'unknown', name: null, host, tenant: null, selfHosted: false, byPath: false };
}

/** Pistas del proveedor de identidad en los TXT del dominio. */
export function idpHintsFromTxt(txtRecords) {
    const hints = [];
    for (const rec of Array.isArray(txtRecords) ? txtRecords : []) {
        const txt = String(rec || '').trim();
        let m = txt.match(/^DirectFedAuthUrl\s*=\s*(\S+)/i);
        if (m) {
            const idp = identifyIdp(m[1]);
            if (idp) hints.push({ ...idp, source: 'directfed' });
            continue;
        }
        m = txt.match(/^v=zoomadn\b.*?\bidp[\w.]*=\s*([a-z0-9.-]+)/i);
        if (m) {
            const idp = identifyIdp(m[1]);
            if (idp) hints.push({ ...idp, source: 'zoom' });
            continue;
        }
        if (/^duo_sso_verification\s*=/i.test(txt)) {
            const p = (KB.identity_providers || []).find(x => x.id === 'duo');
            hints.push({ id: 'duo', name: p ? p.name : 'Duo', host: null, tenant: null, selfHosted: false, byPath: false, source: 'duo_txt' });
        }
    }
    // Un mismo proveedor (y host) basta una vez, aunque lo publiquen varios registros.
    const seen = new Set();
    return hints.filter((h) => {
        const key = `${h.id}|${h.host || ''}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

/**
 * Veredicto de identidad.
 *
 * @param {object|null|undefined} realm  respuesta de getIdentityRealm(); null/undefined si
 *        no se consultó (ajuste apagado o análisis sin segundo plano)
 * @param {string[]} txtRecords  TXT del ápex del dominio
 * @returns {{
 *   realm: 'managed'|'federated'|'not_m365'|'consumer'|'unavailable'|'off',
 *   m365Idp: object|null,     proveedor en el que Microsoft delega el inicio de sesión
 *   dnsHints: object[],       proveedores que el DNS del dominio publica
 *   idp: object|null,         el más fiable de los anteriores
 *   brand: string|null, protocol: string|null, seamlessSso: boolean
 * }}
 */
export function classifyIdentity(realm, txtRecords = []) {
    let status;
    if (!realm) status = 'off';
    else if (realm.status !== 'ok') status = 'unavailable';
    else if (realm.consumer) status = 'consumer';
    else if (realm.namespaceType === 'Managed') status = 'managed';
    else if (realm.namespaceType === 'Federated') status = 'federated';
    else status = 'not_m365';

    const m365Idp = status === 'federated'
        ? (identifyIdp(realm.authUrl) || { id: 'unknown', name: null, host: null, tenant: null, selfHosted: false, byPath: false })
        : null;
    const dnsHints = idpHintsFromTxt(txtRecords);
    const org = status === 'managed' || status === 'federated';
    return {
        realm: status,
        m365Idp: m365Idp ? { ...m365Idp, source: 'realm' } : null,
        dnsHints,
        idp: m365Idp ? { ...m365Idp, source: 'realm' } : (dnsHints.find(h => h.id !== 'entra' && h.id !== 'unknown') || dnsHints.find(h => h.id !== 'entra') || null),
        brand: org && realm.brand ? String(realm.brand) : null,
        protocol: status === 'federated' && realm.protocol ? String(realm.protocol) : null,
        seamlessSso: status === 'managed' && realm.seamlessSso === true
    };
}
