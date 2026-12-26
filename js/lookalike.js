/**
 * lookalike.js
 * Dominios parecidos al auditado (typosquatting): los que un atacante registraría para
 * que un correo de "acme-es.com" o "acrne.es" pase por uno de "acme.es".
 *
 * POR QUÉ IMPORTA PARA EL CORREO
 * El fraude de pago (BEC) rara vez suplanta el dominio real, que DMARC protege: usa uno
 * parecido. Lo que lo hace posible es que ese dominio pueda RECIBIR correo, para que la
 * víctima conteste. Por eso se mira el MX de cada variante, no si tiene web.
 *
 * NO PUNTÚA. Que un tercero registre un parecido no depende del dominio auditado, y
 * distinguir un registro defensivo del propio dominio de uno hostil es una heurística
 * (mismos MX o NS, o un SPF o DMARC que apuntan al auditado). Se informa, con esa
 * salvedad, y sin llamar "ajeno" a lo que solo no tiene un vínculo visible.
 *
 * ES PURO: genera candidatos y clasifica respuestas ya resueltas. Las consultas las
 * hace api.js (checkLookalikes).
 */
import { extractRootDomain, isSameOrSubdomain } from './utils.js';
import { identifyMX, identifySPFService } from './analyzer.js';
import { KB } from './knowledge.js';
import { parseSPF, parseDMARC } from './parsers.js';
import { evaluateDmarc } from './dmarc.js';
import { RECENT_CERT_DAYS } from './ct.js';

// TLD a los que se prueba a cambiar el dominio. Genéricos y de uso común en fraude, más
// .es y .eu por el mercado de la herramienta.
const SWAP_TLDS = ['com', 'es', 'net', 'org', 'eu', 'co', 'io', 'info', 'biz', 'online'];

// Sustituciones que engañan a la vista en una bandeja de entrada.
const HOMOGLYPHS = [
    ['o', '0'], ['0', 'o'], ['l', '1'], ['1', 'l'], ['i', 'l'], ['l', 'i'],
    ['m', 'rn'], ['rn', 'm'], ['w', 'vv'], ['vv', 'w'], ['d', 'cl'], ['cl', 'd']
];

// Teclas adyacentes en teclado QWERTY (typosquatting común al teclear).
const KEYBOARD_NEIGHBORS = {
    a: 'qs', b: 'vn', c: 'xv', d: 'sf', e: 'wr', f: 'dg', g: 'fh',
    i: 'uo', k: 'jl', l: 'k', m: 'n', n: 'bm', o: 'ip', p: 'o',
    r: 'et', s: 'ad', t: 'ry', u: 'yi', v: 'cb', w: 'qe'
};

// Afijos típicos de suplantación BEC / facturación / soporte.
const BEC_AFFIXES = ['mail', 'corp', 'pay', 'sec'];

// Confusables Unicode (cirílico visualmente idéntico al latino) convertibles a Punycode RFC 5890.
const IDN_CONFUSABLES = [
    ['a', '\u0430'],
    ['e', '\u0435'],
    ['o', '\u043e'],
    ['p', '\u0440'],
    ['c', '\u0441'],
    ['x', '\u0445'],
    ['i', '\u0456']
];

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const isValidLabel = (label) => LABEL_RE.test(label) && (!label.includes('--') || label.startsWith('xn--'));

/**
 * Variantes del dominio registrable, por orden de prioridad (las más usadas en fraude
 * primero), sin repetir, sin el original y como mucho `max`.
 * @returns {Array<{domain: string, technique: string}>}
 */
export function generateLookalikes(domain, { max = 100 } = {}) {
    const root = extractRootDomain(String(domain || '').toLowerCase().replace(/\.$/, ''));
    const dot = root.indexOf('.');
    if (dot <= 0) return [];
    const label = root.slice(0, dot);
    const suffix = root.slice(dot + 1);

    const out = [];
    const seen = new Set([root]);
    const push = (lbl, sfx, technique) => {
        if (!isValidLabel(lbl)) return;
        const candidate = `${lbl}.${sfx}`;
        if (seen.has(candidate)) return;
        seen.add(candidate);
        out.push({ domain: candidate, technique });
    };

    // 1. Mismo nombre, otro TLD: acme.es → acme.com
    for (const tld of SWAP_TLDS) if (tld !== suffix) push(label, tld, 'tld');
    // 2. El país metido en el nombre: acme.es → acme-es.com, acmees.com
    if (suffix !== 'com') {
        const flat = suffix.replace(/\./g, '');
        push(`${label}-${flat}`, 'com', 'combo');
        push(`${label}${flat}`, 'com', 'combo');
    }
    // 3. Homoglifos: acme → acrne
    for (const [from, to] of HOMOGLYPHS) {
        let i = label.indexOf(from);
        while (i !== -1) {
            push(label.slice(0, i) + to + label.slice(i + from.length), suffix, 'homoglyph');
            i = label.indexOf(from, i + 1);
        }
    }
    // 4. Omisión de una letra: acme → acm (solo en nombres de 4 o más)
    if (label.length >= 4) {
        for (let i = 0; i < label.length; i++) push(label.slice(0, i) + label.slice(i + 1), suffix, 'omission');
    }
    // 5. Dos letras contiguas cambiadas de orden: acme → amce
    for (let i = 0; i < label.length - 1; i++) {
        if (label[i] === label[i + 1]) continue;
        push(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2), suffix, 'transposition');
    }
    // 6. Una letra repetida: acme → accme
    for (let i = 0; i < label.length; i++) push(label.slice(0, i + 1) + label[i] + label.slice(i + 1), suffix, 'repetition');
    // 7. Un guion en medio: acme → ac-me
    for (let i = 1; i < label.length; i++) push(`${label.slice(0, i)}-${label.slice(i)}`, suffix, 'hyphenation');
    // 8. Afijos BEC y plural: acme-mail.com, acme-pay.com, secure-acme.com, acmes.com
    if (!label.endsWith('s')) push(`${label}s`, suffix, 'affix');
    for (const w of BEC_AFFIXES) {
        push(`${label}-${w}`, suffix, 'affix');
    }
    push(`secure-${label}`, suffix, 'affix');
    // 9. Proximidad de teclado QWERTY: acme → acnw
    for (let i = 0; i < label.length; i++) {
        const adj = KEYBOARD_NEIGHBORS[label[i]];
        if (!adj) continue;
        for (const ch of adj) {
            push(label.slice(0, i) + ch + label.slice(i + 1), suffix, 'keyboard');
        }
    }
    // 10. Homoglifos IDN (cirílico → Punycode xn--): una sustitución visual por variante.
    for (const [ascii, unicode] of IDN_CONFUSABLES) {
        const idx = label.indexOf(ascii);
        if (idx === -1) continue;
        const spoofedLabel = label.slice(0, idx) + unicode + label.slice(idx + 1);
        try {
            const punyHost = new URL(`https://${spoofedLabel}.${suffix}`).hostname;
            const punyDot = punyHost.indexOf('.');
            if (punyDot > 0) {
                const punyLabel = punyHost.slice(0, punyDot);
                if (punyLabel.startsWith('xn--')) push(punyLabel, suffix, 'idn_homoglyph');
            }
        } catch {
            // Ignora etiquetas inválidas para Punycode
        }
    }

    return out.slice(0, max);
}

const norm = (h) => String(h || '').toLowerCase().replace(/\.$/, '');

/**
 * Nombres a los que apuntan el SPF y el DMARC de una variante: el `redirect=` del SPF y
 * los dominios de las direcciones `rua`/`ruf` del DMARC. Si alguno es del dominio
 * auditado, la variante es suya: nadie delega su SPF entero ni manda sus informes DMARC a
 * otro. Los `include:` NO cuentan: incluir el SPF de un proveedor es lo normal, y
 * auditando a ese proveedor (google.com, salesforce.com) haría "propio" a cualquier
 * parecido que lo use.
 * @param {string[]} txtRecords TXT del ápex de la variante (valores ya sin comillas)
 * @param {string[]} dmarcRecords TXT de _dmarc.<variante>
 */
export function ownershipLinks(txtRecords = [], dmarcRecords = []) {
    const links = [];
    for (const txt of txtRecords) {
        if (!/^v=spf1(?:\s|$)/i.test(txt.trim())) continue;
        for (const m of txt.matchAll(/(?:^|\s)redirect=([^\s]+)/gi)) links.push(norm(m[1]));
    }
    for (const txt of dmarcRecords) {
        if (!/^v=DMARC1\b/i.test(txt.trim())) continue;
        for (const m of txt.matchAll(/mailto:[^@\s,;!]+@([^\s,;!]+)/gi)) links.push(norm(m[1]));
    }
    return [...new Set(links)];
}

// Un MX tiene que ser un nombre de host: "300 ~." (un truco de algunos aparcamientos de
// dominios) no entrega correo a ningún sitio.
export const isDeliverableMx = (host) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(norm(host));

// MX y NS que son los MISMOS para todos los clientes de un proveedor. Coincidir en ellos
// no prueba nada: un parecido montado por un atacante en Google Workspace tiene
// exactamente los MX de cualquier empresa que esté en Google. Los de Microsoft 365
// (<dominio>.mail.protection.outlook.com) o Proofpoint son de cada cliente y sí cuentan.
const SHARED_MX = [
    /(^|\.)aspmx\.l\.google\.com$/, /^aspmx\d*\.googlemail\.com$/, /^smtp\.google\.com$/,
    /^mx\d*\.zoho(mail)?\.[a-z.]+$/,
    /^mx0\d\.mail\.icloud\.com$/,
    /^mail(sec)?\.protonmail\.ch$/,
    /^in\d+-smtp\.messagingengine\.com$/, // Fastmail
    /\.yahoodns\.net$/,
    /^mx\.yandex\.(net|ru)$/,
    /\.mimecast\.(com|co\.za)$/,
    /\.iberlayer\.com$/, // Iberlayer (poster1i..4i compartidos entre clientes)
    /^mx\d+\.hornetsecurity\.com$/, // Hornetsecurity
    /^vade-mx-[a-z0-9-]+\.hornetsecurity\.com$/, // Hornetsecurity / Vade
    /^mx\d+\.cloud\.vadesecure\.com$/, // Vade Cloud
    /^(mx|fallbackmx|lastmx)\.spamexperts\.(com|eu|net)$/, // SpamExperts
    /^cluster\d+[a-z]?\.(eu|us|apac)\.messagelabs\.com$/, // Symantec MessageLabs
    /^mx-\d+-[a-z0-9-]+\.prod\.hydra\.sophos\.com$/, // Sophos Email
    /^(eu|us|uk|au)-esec-\d+\.heimdalsecurity\.com$/, // Heimdal Email Security
    /^mailstream-[a-z0-9-]+\.mxrecord\.(mx|io)$/, // Cloudflare Email Security (Area 1)
    /^in\.tmes\.trendmicro\.(com|eu)$/, // Trend Micro Email Security (compartido; <cliente>.in.tmes.* sí es único)
    /^(mailstore\d*|smtp)\.secureserver\.net$/, // GoDaddy
    /^mx\d*\.mail\.ovh\.net$/,
    /^mx\d+\.(ionos|1and1)\.[a-z.]+$/,
    /^mx\d*\.hostinger\.[a-z.]+$/,
    /^mx\d*\.privateemail\.com$/, // Namecheap
    /^(spool|fb)\.mail\.gandi\.net$/,
    /^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/ // Amazon WorkMail / SES
];
// Servidores de nombres por defecto de los registradores y hostings grandes.
const SHARED_NS = [
    /\.domaincontrol\.com$/, // GoDaddy
    /\.registrar-servers\.com$/, // Namecheap
    /\.ui-dns\.[a-z]+$/, // IONOS
    /(^|\.)ovh\.net$/,
    /\.dns-parking\.com$/, // Hostinger
    /\.digitalocean\.com$/,
    /\.linode\.com$/,
    /\.googledomains\.com$/,
    /\.name-services\.com$/, // eNom
    /\.wixdns\.net$/,
    /\.squarespacedns\.com$/
];
const isShared = (patterns) => (h) => patterns.some(re => re.test(h));

// Servicios agregadores públicos de informes DMARC: muchos clientes sin relación entre
// sí envían sus RUA a estos dominios (p. ej. dmarc_rua@emaildefense.proofpoint.com), así
// que compartirlos NO prueba propiedad común.
const EXTRA_SHARED_DMARC_REPORTERS = [
    'sdmarc.net', 'dmarcly.com', 'dmarcadvisor.com', 'mailhardener.com',
    'fraudmarc.com', 'dmarcreport.com', 'skysnag.com', 'sendmarc.com',
    'dmarcanalyzer.com', 'cloudflare.com', 'dmarc-reports.cloudflare.net',
    'redmarcian.com'
];

const FREEMAIL_DOMAINS = new Set([
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com',
    'yahoo.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com',
    'gmx.com', 'gmx.de', 'gmx.net', 'web.de', 'fastmail.com', 'zoho.com',
    'aol.com', 'mail.com'
]);

function isSharedDmarcReporter(host) {
    const h = norm(host);
    if (!h) return true;
    const kbPatterns = (KB.dmarc_reporters || []).map(e => norm(e.pattern)).filter(Boolean);
    for (const pat of [...kbPatterns, ...EXTRA_SHARED_DMARC_REPORTERS]) {
        if (h === pat || h.endsWith(`.${pat}`)) return true;
    }
    return false;
}

/**
 * Direcciones `mailto:` de informes DMARC (rua/ruf) que NO pertenecen a agregadores
 * públicos compartidos. Si dos dominios envían sus informes DMARC al mismo buzón o al
 * mismo dominio de informes corporativo (p. ej. `dmarc@acme.dev`), comparten propietario.
 * @param {string[]} dmarcRecords TXT de _dmarc.<dominio>
 * @returns {string[]} direcciones normalizadas `local@dominio`
 */
export function extractDmarcReportAddrs(dmarcRecords = []) {
    const out = [];
    for (const txt of Array.isArray(dmarcRecords) ? dmarcRecords : []) {
        if (!/^v=DMARC1\b/i.test(String(txt || '').trim())) continue;
        for (const m of String(txt).matchAll(/mailto:([^@\s,;!]+)@([^\s,;!]+)/gi)) {
            const local = m[1].toLowerCase();
            const host = norm(m[2]);
            if (!local || !host || isSharedDmarcReporter(host)) continue;
            out.push(`${local}@${host}`);
        }
    }
    return [...new Set(out)];
}

// Prefijos de verificación de propiedad en TXT con valores de alta entropía ligados a una
// cuenta concreta (Google Search Console, Microsoft 365, Atlassian, DocuSign…). Dos
// organizaciones distintas no publican el mismo token exacto.
const VERIFICATION_TOKEN_PREFIXES = [
    'google-site-verification',
    'atlassian-domain-verification',
    'facebook-domain-verification',
    'apple-domain-verification',
    'adobe-idp-site-verification',
    'docusign',
    'stripe-verification',
    'slack-domain-verification',
    'notion-domain-verification',
    'miro-verification',
    'dropbox-domain-verification',
    'box-domain-verification',
    'zoom-domain-verification',
    'duo_sso_verification',
    'cisco-ci-domain-verification',
    'have-i-been-pwned-verification',
    'globalsign-domain-verification',
    'openai-domain-verification',
    'anthropic-domain-verification',
    'hubspot-developer-verification'
];

/**
 * Extrae tokens de verificación de propiedad TXT normalizados (`prefijo=valor`) con
 * suficiente entropía para identificar dos dominios bajo la misma cuenta.
 * @param {string[]} txtRecords TXT del ápex del dominio
 * @returns {string[]}
 */
export function extractVerificationTokens(txtRecords = []) {
    const out = [];
    for (const raw of Array.isArray(txtRecords) ? txtRecords : []) {
        const txt = String(raw || '').trim();
        if (!txt) continue;
        const eq = txt.indexOf('=');
        if (eq <= 0) continue;
        const prefix = txt.slice(0, eq).trim().toLowerCase();
        const val = txt.slice(eq + 1).trim();
        if (!val || /\s/.test(val)) continue;
        if (prefix === 'ms') {
            if (/^ms\d{6,}$/i.test(val) || /^[a-z0-9]{10,}$/i.test(val)) {
                out.push(`ms=${val.toLowerCase()}`);
            }
            continue;
        }
        if (val.length >= 16 && VERIFICATION_TOKEN_PREFIXES.includes(prefix)) {
            out.push(`${prefix}=${val}`);
        }
    }
    return [...new Set(out)];
}

/**
 * Motivo por el que una variante se vincula al dominio auditado como propia, o null si no
 * hay vínculo suficiente.
 *   'mx'           — mismos MX no compartidos o bajo el dominio auditado
 *   'ns'           — mismo juego de NS no compartido o bajo el dominio auditado
 *   'link'         — SPF redirect= o DMARC rua/ruf apuntando al dominio auditado
 *   'dmarc_shared' — mismo destino de informes DMARC corporativo (no agregador público)
 *   'txt_token'    — mismo token de verificación TXT de propiedad
 * @returns {'mx'|'ns'|'link'|'dmarc_shared'|'txt_token'|null}
 */
export function lookalikeOwnershipReason(
    { mx = [], ns = [], links = [], dmarcAddrs = [], txtTokens = [] } = {},
    baseline = {}
) {
    const mxHosts = mx.map(norm).filter(isDeliverableMx);
    const nsHosts = ns.map(norm).filter(Boolean);
    const base = norm(baseline.domain);
    const baseMx = new Set((baseline.mx || []).map(norm));
    const baseNs = [...new Set((baseline.ns || []).map(norm))].sort();

    const underBase = (h) => !!base && isSameOrSubdomain(h, base);
    // Mismos MX solo cuenta si alguno es de este cliente y no un MX que comparte todo el mundo.
    const sameMx = mxHosts.length > 0 && mxHosts.every(h => baseMx.has(h) || underBase(h))
        && mxHosts.some(h => underBase(h) || !isShared(SHARED_MX)(h));
    if (sameMx) return 'mx';

    const sortedNs = [...new Set(nsHosts)].sort();
    const sameNs = sortedNs.length > 0 && (
        (sortedNs.length === baseNs.length && sortedNs.every((h, i) => h === baseNs[i])
            && !sortedNs.every(isShared(SHARED_NS)))
        || sortedNs.every(underBase)
    );
    if (sameNs) return 'ns';

    if (links.some(underBase)) return 'link';

    const baseDmarc = (baseline.dmarcAddrs || []).filter(Boolean);
    if (dmarcAddrs.length > 0 && baseDmarc.length > 0) {
        const baseAddrSet = new Set(baseDmarc);
        const baseDomainSet = new Set(
            baseDmarc.map(a => a.split('@')[1]).filter(h => h && !FREEMAIL_DOMAINS.has(h))
        );
        const sharedDmarc = dmarcAddrs.some((addr) => {
            if (baseAddrSet.has(addr)) return true;
            const host = addr.split('@')[1];
            return !!host && !FREEMAIL_DOMAINS.has(host) && baseDomainSet.has(host);
        });
        if (sharedDmarc) return 'dmarc_shared';
    }

    const baseTokens = new Set((baseline.txtTokens || []).filter(Boolean));
    if (txtTokens.length > 0 && baseTokens.size > 0 && txtTokens.some(tok => baseTokens.has(tok))) {
        return 'txt_token';
    }

    return null;
}

/**
 * Clasifica una variante ya resuelta.
 *   own        — probablemente del propio dominio (registro defensivo): ver lookalikeOwnershipReason
 *   mx         — sin vínculo visible con el auditado y con MX: puede recibir correo
 *   registered — registrada, sin MX que entregue
 * @param {{ mx: string[], ns: string[], links?: string[], dmarcAddrs?: string[], txtTokens?: string[] }} lookalike
 * @param {{ domain: string, mx: string[], ns: string[], dmarcAddrs?: string[], txtTokens?: string[] }} baseline el dominio auditado
 */
export function classifyLookalike(lookalike = {}, baseline = {}) {
    if (lookalikeOwnershipReason(lookalike, baseline)) return 'own';
    const mxHosts = (lookalike.mx || []).map(norm).filter(isDeliverableMx);
    return mxHosts.length ? 'mx' : 'registered';
}

// ===== Riesgo de cada parecido =====
// Un veredicto con reglas fijas, sin puntuaciones opacas: cada nivel dice por qué. Las
// señales son públicas (DNS, RDAP, Certificate Transparency) y ninguna prueba intención:
// un parecido puede ser de una empresa legítima con un nombre cercano.
//
//   high    — puede enviar correo autenticado (buzones reales en un proveedor, o un SPF que
//             autoriza servidores o servicios de envío) y además se registró hace menos de
//             NEW_DOMAIN_DAYS días (rdap.js) o es un homoglifo, casi idéntico a la vista
//   medium  — puede enviar correo autenticado, sin lo anterior; o se registró hace poco pero
//             solo recibe, reenvía o aparca; o, sin fecha de registro, su primer certificado
//             es de hace menos de RECENT_CERT_DAYS días
//   low     — no recibe correo, o solo lo reenvía o lo aparca: se queda con lo que llegue
//             mal dirigido, pero no puede escribir en nombre de nadie
//   own     — vinculado al dominio auditado (registro defensivo, ver classifyLookalike)
//
// Un dominio con más de ESTABLISHED_DOMAIN_DAYS días baja un nivel: los de fraude duran
// semanas, y uno de hace años suele ser de otra organización con un nombre cercano.
//   pending — falta la fecha de registro, que puede subirlo a alto

export const ESTABLISHED_DOMAIN_YEARS = 5;
const ESTABLISHED_DOMAIN_DAYS = ESTABLISHED_DOMAIN_YEARS * 365;

// MX que solo reenvían el correo a otro buzón (servicios de reenvío y los de los
// registradores) o que lo aparcan. Sin ellos, un MX desconocido cuenta como servidor.
const MX_FORWARDING = [
    /^eforward\d*\.registrar-servers\.com$/, // Namecheap
    /^fwd\d*\.porkbun\.com$/,
    /^route\d*\.mx\.cloudflare\.net$/, // Cloudflare Email Routing
    /^mx\d*\.improvmx\.com$/,
    /^mx\d*\.forwardemail\.net$/
];
const MX_PARKING = [/^park-mx\.above\.com$/];
// Sus `include` autorizan a los reenviadores, no un envío propio.
const SPF_FORWARDING = [
    /(^|\.)efwd\.registrar-servers\.com$/,
    /^_spf\.porkbun\.com$/,
    /^_spf\.mx\.cloudflare\.net$/,
    /^spf\.improvmx\.com$/,
    /^spf\.forwardemail\.net$/
];

/** Qué hace el MX de un parecido: aparcamiento, reenvío, buzones en un proveedor o servidor. */
export function lookalikeMxProfile(mx = [], domain = '') {
    const hosts = mx.map(norm).filter(isDeliverableMx);
    const all = (patterns) => hosts.length > 0 && hosts.every(h => patterns.some(re => re.test(h)));
    // Aparcamiento y reenvío van ANTES de identifyMX: servicios como Cloudflare Email Routing,
    // ImprovMX o Forward Email están en KB.mx como proveedor, pero solo reenvían (no tienen buzón).
    if (all(MX_PARKING)) return { kind: 'parking' };
    if (all(MX_FORWARDING)) return { kind: 'forwarding' };
    const provider = hosts.map(h => identifyMX(h, domain)).find(id => id.type === 'provider');
    if (provider) return { kind: 'mailbox', provider: provider.name };
    return { kind: 'server' };
}

/**
 * A quién autoriza a enviar el SPF de un parecido (solo los mecanismos `+`). Un `include`
 * de un reenviador no cuenta, ni `mx` cuando el MX solo reenvía o aparca.
 * @returns {string[]} nombres de servicio, o 'servers' para IP, `a`, `mx` y `exists`
 */
export function lookalikeSpfSenders(spf, mxKind) {
    const senders = [];
    for (const e of parseSPF(spf || '')) {
        if (e.qualifier !== '+') continue;
        if (e.type === 'ip4' || e.type === 'ip6' || e.type === 'a' || e.type === 'exists') senders.push('servers');
        else if (e.type === 'mx' && mxKind !== 'forwarding' && mxKind !== 'parking') senders.push('servers');
        else if (e.type === 'include' || e.type === 'redirect') {
            const target = norm(e.value);
            if (SPF_FORWARDING.some(re => re.test(target))) continue;
            const svc = identifySPFService(target);
            senders.push(svc && !svc.is_unknown ? svc.name : target);
        }
    }
    return [...new Set(senders)];
}

/**
 * Veredicto de riesgo de un parecido ya resuelto (checkLookalikes), con su fecha de
 * registro (`age`, rdap.js) y su certificado (`cert`, ct.js) si los tiene.
 * @returns {{ level: 'high'|'medium'|'low'|'own'|'pending', reasons: Array<{ key: string }> }}
 *          `reasons` en orden de peso, neutros de idioma (los traduce el viewmodel)
 */
export function assessLookalikeRisk(f) {
    if (f.kind === 'own') {
        const key = f.ownReason === 'dmarc_shared' ? 'own_dmarc'
            : f.ownReason === 'txt_token' ? 'own_txt'
                : 'own';
        const reasons = [{ key }];
        if (f.dmarc !== undefined) {
            const ev = f.dmarc ? evaluateDmarc(parseDMARC(f.dmarc)) : null;
            const enforced = !!ev && ev.processing === 'full' && ev.effective.floor !== 'none';
            const spfLocked = typeof f.spf === 'string' && /^v=spf1\s+-all\s*$/i.test(f.spf.trim());
            if (enforced && ev.effective.floor === 'reject' && ev.enforcement && spfLocked) {
                reasons.push({ key: 'own_locked' });
            } else if (!enforced) {
                reasons.push({ key: 'own_spoofable' });
            }
        }
        return { level: 'own', reasons };
    }
    if (f.kind !== 'mx') return { level: 'low', reasons: [{ key: 'no_mx' }] };

    const reasons = [];
    const age = f.age || null;
    const cert = f.cert || null;
    const isNew = !!age && age.status === 'new';
    // Sin fecha de registro, un primer certificado muy reciente es compatible con un
    // dominio nuevo (o con uno antiguo que estrena web): sube a medio, no a alto.
    const firstCertRecent = !!age && age.status === 'unknown' && !!cert
        && typeof cert.firstSeenDays === 'number' && cert.firstSeenDays <= RECENT_CERT_DAYS;

    if (isNew) reasons.push({ key: 'new', days: age.days });
    if (isNew && cert && cert.status === 'recent') reasons.push({ key: 'cert_new', days: cert.days });
    if (firstCertRecent) reasons.push({ key: 'first_cert', days: cert.firstSeenDays });

    const mx = lookalikeMxProfile(f.mx || [], f.domain);
    const senders = lookalikeSpfSenders(f.spf, mx.kind);
    const canSend = mx.kind === 'mailbox' || senders.length > 0;
    if (mx.kind === 'mailbox') reasons.push({ key: 'mailbox', provider: mx.provider });
    else {
        reasons.push({ key: mx.kind === 'server' ? 'receives' : mx.kind });
        // `spf` undefined: la consulta falló, y no se puede decir que no tenga.
        reasons.push(senders.length ? { key: 'sends', what: senders[0] }
            : { key: f.spf === undefined ? 'spf_unknown' : f.spf ? 'no_send' : 'no_spf' });
    }
    const homoglyph = (f.technique === 'homoglyph' || f.technique === 'idn_homoglyph') && canSend;
    if (homoglyph) reasons.push({ key: 'homoglyph' });
    if (age && age.status === 'old') reasons.push({ key: 'old', registered: age.registered });
    else if (age && age.status === 'unknown') reasons.push({ key: 'age_unknown' });

    let level;
    const established = !!age && age.status === 'old' && age.days >= ESTABLISHED_DOMAIN_DAYS;
    if (mx.kind === 'parking') level = isNew ? 'medium' : 'low';
    else if (homoglyph) level = established ? 'medium' : 'high';
    else if (isNew) level = canSend ? 'high' : 'medium';
    else if (canSend) level = established ? 'low' : 'medium';
    else level = firstCertRecent ? 'medium' : 'low';
    if (age && age.status === 'checking' && level !== 'high') level = 'pending';
    return { level, reasons };
}

/** Orden del panel y del informe: lo más peligroso primero. */
export const RISK_RANK = { high: 0, medium: 1, pending: 2, low: 3, own: 4 };
