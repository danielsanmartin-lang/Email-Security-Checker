// techStack.js
// Consolida en un mapa por áreas de negocio toda la pila tecnológica detectada en el
// análisis (MX, SPF, TXT, DMARC RUA/RUF, TLS-RPT, SSO/IdP, NS y Awareness).
// Módulo puro (sin red ni DOM): lo comparten el panel en vivo y los informes exportados.
import { identifyMX, identifyDMARCReporter } from './analyzer.js';

export const STACK_GROUPS = [
    'email_security',
    'email_platform',
    'identity_security',
    'collaboration',
    'crm_marketing',
    'cloud_infra'
];

const AWARENESS_TXT_NAMES = new Set([
    'KnowBe4',
    'Proofpoint Security Awareness',
    'Cofense PhishMe',
    'Hoxhunt',
    'Barracuda Security Awareness',
    'SoSafe'
]);

const IDENTITY_TXT_NAMES = new Set([
    'SpyCloud (exposición de credenciales)',
    'Duo Security (Cisco)'
]);

const COLLAB_TXT_NAMES = new Set([
    'Atlassian',
    'DocuSign',
    'Adobe Acrobat Sign',
    'Adobe',
    'Zoom',
    'Cisco Webex',
    'Cisco Webex / Control Hub (verificación de dominio)',
    'Slack',
    'Dropbox',
    'Box',
    'Notion',
    'Miro',
    'Smartsheet',
    'Canva'
]);

const CRM_TXT_NAMES = new Set([
    'Stripe',
    'Meta (Facebook)'
]);

const CLOUD_TXT_NAMES = new Set([
    'Cloudflare'
]);

const NAME_ALIASES = {
    'Cisco Webex / Control Hub (verificación de dominio)': 'Cisco Webex',
    'Amazon SES/WorkMail': 'Amazon SES / WorkMail',
    'Duo (Cisco)': 'Duo Security (Cisco)',
    'KnowBe4 (KSAT)': 'KnowBe4',
    'Proofpoint Security Awareness (ex-Wombat)': 'Proofpoint Security Awareness',
    'Cofense PhishMe': 'Cofense',
    'Barracuda Security Awareness Training (PhishLine)': 'Barracuda Security Awareness',
    'SafeTitan (TitanHQ / ex-CyberRiskAware)': 'SafeTitan (TitanHQ)',
    'Trend Micro': 'Trend Micro Email Security'
};

function normalizeVendorName(name) {
    const raw = String(name || '').trim();
    return NAME_ALIASES[raw] || raw;
}

function canonKey(name) {
    return normalizeVendorName(name).toLowerCase().replace(/[^a-z0-9]+/g, '');
}

/**
 * Herramientas dedicadas de gestión/reporte DMARC identificadas en `rua`/`ruf` (y SPF).
 * @returns {string[]}
 */
export function detectDmarcTools(result) {
    if (!result) return [];
    const seen = new Set();
    const out = [];
    const push = (name) => {
        if (!name || seen.has(name)) return;
        seen.add(name);
        out.push(name);
    };
    for (const uri of [...(result.dmarcRua || []), ...(result.dmarcRuf || [])]) {
        push(identifyDMARCReporter(uri));
    }
    for (const svc of result.spfServices || []) {
        if (svc && svc.cat_label === 'DMARC/SPF') push(svc.name);
    }
    return out;
}

function groupForTxt(v) {
    if (v.stack) return v.stack;
    if (v.category === 'seg' || v.category === 'ices' || AWARENESS_TXT_NAMES.has(v.name)) return 'email_security';
    if (v.category === 'email') return 'email_platform';
    if (IDENTITY_TXT_NAMES.has(v.name)) return 'identity_security';
    if (COLLAB_TXT_NAMES.has(v.name)) return 'collaboration';
    if (v.category === 'crm' || v.category === 'marketing' || v.category === 'support' || CRM_TXT_NAMES.has(v.name)) return 'crm_marketing';
    if (CLOUD_TXT_NAMES.has(v.name)) return 'cloud_infra';
    return null;
}

function groupForSpf(svc) {
    if (!svc || svc.is_unknown) return null;
    if (svc.category === 'seg' || svc.category === 'ices') return null; // ya entra vía segList/icesList
    if (svc.cat_label === 'Concienciación' || svc.cat_label === 'DMARC/SPF') return 'email_security';
    if (svc.category === 'email' || svc.category === 'transactional' || svc.category === 'signatures') return 'email_platform';
    if (svc.cat_label === 'Firmas Digitales' || svc.name === 'Atlassian') return 'collaboration';
    if (svc.category === 'crm' || svc.category === 'marketing' || svc.category === 'support'
        || ['RRHH', 'ITSM', 'Turismo/CRM', 'ERP/CRM'].includes(svc.cat_label)) {
        return 'crm_marketing';
    }
    if (svc.cat_label === 'Statuspage / DevOps') return 'cloud_infra';
    return null;
}

/**
 * Construye el mapa consolidado y deduplicado de pila tecnológica del dominio.
 * @returns {{ groups: Array<{ id: string, items: Array<{ name: string, sources: string[], fips?: boolean, possible?: boolean }> }>, total: number, dmarcTools: string[] }}
 */
export function buildTechStack(result) {
    if (!result) return { groups: [], total: 0, dmarcTools: [] };

    const buckets = new Map(STACK_GROUPS.map(id => [id, new Map()]));
    const add = (groupId, rawName, source, opts = {}) => {
        const name = normalizeVendorName(rawName);
        if (!name || !buckets.has(groupId)) return;
        const map = buckets.get(groupId);
        const key = canonKey(name);
        if (!key) return;
        let entry = map.get(key);
        if (!entry) {
            entry = { name, sources: [] };
            if (opts.possible) entry.possible = true;
            if (opts.fips) entry.fips = true;
            map.set(key, entry);
        } else {
            if (!opts.possible && entry.possible) delete entry.possible;
            if (opts.fips) entry.fips = true;
        }
        if (source && !entry.sources.includes(source)) entry.sources.push(source);
    };

    const domain = result.domain || '';
    const orgDomain = result.dmarcOrgDomain || null;

    // 1. Seguridad de correo, DMARC, TLS-RPT y Awareness
    // Si un SEG aparece en segList pero NO en el MX (outOfPath: solo SPF/TXT/DKIM),
    // se etiqueta con su señal real (p. ej. SPF) en vez de "SEG" entrante para no inducir
    // a error sobre qué filtra realmente el correo entrante.
    const segSourceOf = (seg) => {
        const ev = Array.isArray(seg.evidence) ? seg.evidence : [];
        if (ev.some(e => e.signal === 'mx' || e.signal === 'mta_sts')) return 'seg';
        if (ev.some(e => e.signal === 'spf' || e.signal === 'spf_nested')) return 'spf';
        if (ev.some(e => e.signal === 'txt')) return 'txt';
        return 'seg';
    };
    for (const seg of result.segList || []) {
        const possible = (typeof seg.score === 'number' && seg.score < 0.5) || !!seg.unconfirmed;
        add('email_security', seg.name, segSourceOf(seg), { possible });
    }
    for (const ices of result.icesList || []) {
        const possible = typeof ices.score === 'number' && ices.score < 0.5;
        add('email_security', ices.name, 'ices', { possible });
    }
    const dmarcTools = detectDmarcTools(result);
    for (const tool of dmarcTools) add('email_security', tool, 'dmarc_rua');
    for (const r of result.tlsrptReporters || []) {
        if (r && r.reporter) add('email_security', r.reporter, 'tls_rpt');
    }
    for (const v of (result.awarenessResult && result.awarenessResult.detectedVendors) || []) {
        add('email_security', v.displayName, 'awareness');
    }

    // 2. Plataforma de correo (MX, verificación MX, buzón)
    for (const mx of result.mxRecords || []) {
        const id = identifyMX(mx.host, domain, orgDomain);
        if (id.type === 'provider') {
            add('email_platform', id.name, 'mx', { fips: !!id.fips });
        } else if (id.type === 'verification' && id.vendor) {
            add('email_platform', id.vendor, 'mx_verify');
        }
    }
    const platform = result.mailHosting && result.mailHosting.platform;
    if (platform === 'm365') add('email_platform', 'Microsoft 365', 'mailbox');
    else if (platform === 'google') add('email_platform', 'Google Workspace', 'mailbox');

    // 3. Servicios autorizados en SPF
    for (const svc of result.spfServices || []) {
        const groupId = groupForSpf(svc);
        if (groupId) add(groupId, svc.name, 'spf');
    }

    // 4. Identidad / SSO
    const identity = result.identity;
    if (identity) {
        if (identity.m365Idp && (identity.m365Idp.name || identity.m365Idp.host)) {
            add('identity_security', identity.m365Idp.name || identity.m365Idp.host, 'sso');
        } else if (identity.realm === 'managed') {
            add('identity_security', 'Microsoft Entra ID', 'sso');
        }
        const hasNamedHint = (identity.dnsHints || []).some(h => h && h.name);
        for (const hint of identity.dnsHints || []) {
            if (!hint || (hasNamedHint && !hint.name)) continue;
            if (hint.name || hint.host) {
                add('identity_security', hint.name || hint.host, 'dns_idp');
            }
        }
    }

    // 5. Verificaciones TXT (las que ya entran como SEG/ICES se evitan duplicar si no suman)
    for (const v of result.txtVerifications || []) {
        if (v.category === 'seg' || v.category === 'ices') continue;
        const groupId = groupForTxt(v);
        if (groupId) add(groupId, v.name, 'txt');
    }

    // 6. Proveedor DNS (NS)
    if (result.nsProvider && result.nsProvider.name) {
        add('cloud_infra', result.nsProvider.name, 'ns');
    }

    const groups = [];
    let total = 0;
    for (const id of STACK_GROUPS) {
        const items = [...buckets.get(id).values()];
        if (items.length > 0) {
            groups.push({ id, items });
            total += items.length;
        }
    }

    return { groups, total, dmarcTools };
}
