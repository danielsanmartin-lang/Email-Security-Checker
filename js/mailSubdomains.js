// mailSubdomains.js
// Subdominios con correo, a partir de los nombres que aparecen en Certificate
// Transparency. Lógica pura: qué nombres merece la pena consultar y cómo leer lo que
// devuelven. Las consultas viven en api.js (checkMailSubdomains).
//
// Para qué: la política DMARC del dominio protege a sus subdominios con `sp` (y a los que
// no existen con `np`). Un `p=reject` con `sp=none` deja suplantable justo el subdominio
// que la empresa usa para enviar boletines o notificaciones, y desde el ápex no se ve.
// Los certificados públicos dicen qué subdominios existen sin tocar ningún servidor del
// dominio auditado. Informa, no puntúa.
import { isSameOrSubdomain } from './utils.js';
import { parseDMARC, parseSPF } from './parsers.js';
import { evaluateDmarc } from './dmarc.js';
import { identifySPFService } from './analyzer.js';

// Proveedores SaaS clásicos de Subdomain Takeover. `wildcard: true` indica plataformas cuyo
// DNS responde siempre con sus IPs de borde (Status 0) aunque el recurso esté huérfano: en
// ellas el DNS por sí solo no distingue delegación activa de takeover (hace falta verificar
// la respuesta HTTP), a diferencia de un CNAME cuyo destino devuelve NXDOMAIN confirmado.
export const TAKEOVER_PATTERNS = [
    { pattern: /\.github\.io$/i, provider: 'GitHub Pages', wildcard: true },
    { pattern: /\.(?:herokuapp\.com|herokudns\.com)$/i, provider: 'Heroku', wildcard: true },
    { pattern: /\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/i, provider: 'Amazon S3', wildcard: true },
    { pattern: /\.(?:azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net)$/i, provider: 'Microsoft Azure', wildcard: false },
    { pattern: /^(?!shops\.)[a-z0-9-]+\.myshopify\.com$/i, provider: 'Shopify', wildcard: false },
    { pattern: /\.zendesk\.com$/i, provider: 'Zendesk', wildcard: true },
    { pattern: /\.fastly\.net$/i, provider: 'Fastly', wildcard: false },
    { pattern: /\.ghost\.io$/i, provider: 'Ghost', wildcard: true },
    { pattern: /\.pantheonsite\.io$/i, provider: 'Pantheon', wildcard: true },
    { pattern: /\.surge\.sh$/i, provider: 'Surge.sh', wildcard: true },
    { pattern: /\.bitbucket\.io$/i, provider: 'Bitbucket', wildcard: true },
    { pattern: /\.unbouncepages\.com$/i, provider: 'Unbounce', wildcard: true },
    { pattern: /\.wordpress\.com$/i, provider: 'WordPress', wildcard: false },
    { pattern: /\.wixdns\.net$/i, provider: 'Wix', wildcard: false },
    { pattern: /\.squarespace\.com$/i, provider: 'Squarespace', wildcard: false },
    { pattern: /\.netlify\.(?:app|com)$/i, provider: 'Netlify', wildcard: false },
    { pattern: /\.pages\.dev$/i, provider: 'Cloudflare Pages', wildcard: false },
    { pattern: /\.(?:vercel\.app|now\.sh)$/i, provider: 'Vercel', wildcard: false },
    { pattern: /\.createsend\.com$/i, provider: 'Campaign Monitor', wildcard: false },
    { pattern: /\.mailgun\.org$/i, provider: 'Mailgun', wildcard: false },
    { pattern: /\.sendgrid\.net$/i, provider: 'SendGrid', wildcard: false },
    { pattern: /\.hubspot\.net$/i, provider: 'HubSpot', wildcard: false }
];

/**
 * Evalúa si un CNAME de subdominio es un huérfano confirmado (NXDOMAIN en destino) o una
 * delegación hacia un proveedor SaaS con wildcard DNS donde el DNS no basta para descartar
 * un takeover.
 * @param {string|null} cname
 * @param {boolean} [cnameNxdomain]
 * @returns {{ cname: string|null, danglingCname: boolean, takeoverProvider: string|null, takeoverState: 'dangling'|'wildcard_saas'|null }}
 */
export function detectTakeover(cname, cnameNxdomain = false) {
    if (!cname) return { cname: null, danglingCname: false, takeoverProvider: null, takeoverState: null };
    const clean = String(cname).trim().toLowerCase().replace(/\.$/, '');
    const hit = TAKEOVER_PATTERNS.find(entry => entry.pattern.test(clean));
    const dangling = Boolean(cnameNxdomain);
    const takeoverState = dangling
        ? 'dangling'
        : (hit && hit.wildcard ? 'wildcard_saas' : null);
    return {
        cname: clean,
        danglingCname: dangling,
        takeoverProvider: hit ? hit.provider : null,
        takeoverState
    };
}

/**
 * Resume los servicios remitentes (includes conocidos) y el calificador `all` de un SPF de subdominio.
 * @param {string|null} spf
 * @returns {{ services: string[], qualifier: string|null }}
 */
export function summarizeSubdomainSpf(spf) {
    if (!spf) return { services: [], qualifier: null };
    const tokens = String(spf).trim().split(/\s+/).filter(Boolean);
    const parsed = parseSPF(spf);
    const services = [];
    const seen = new Set();
    for (const item of parsed) {
        if ((item.type === 'include' || item.type === 'redirect') && item.value) {
            const id = identifySPFService(item.value);
            const label = id && id.name ? id.name : item.value;
            if (!seen.has(label)) {
                seen.add(label);
                services.push(label);
            }
        }
    }
    const allToken = tokens.find(t => /^[+\-~?]?all$/i.test(t));
    const qualifier = allToken ? allToken.toLowerCase() : null;
    return { services, qualifier };
}

// Primeras etiquetas que suelen usarse para ENVIAR correo (boletines, notificaciones,
// rebotes de plataformas de marketing). Se consultan primero.
export const SENDING_LABELS = [
    'mail', 'email', 'news', 'newsletter', 'info', 'marketing', 'mkt', 'notificaciones',
    'notifications', 'noreply', 'no-reply', 'bounce', 'bounces', 'em', 'envios', 'correo',
    'smtp', 'alerts', 'mailing', 'comunicaciones'
];

// Cuántos subdominios se consultan como mucho: cada uno cuesta tres consultas DNS.
export const MAX_MAIL_SUBDOMAINS = 15;

/**
 * Elige qué subdominios consultar: solo nombres concretos (sin comodines) que cuelgan del
 * dominio auditado, sin repetir. Primero los de etiquetas de envío y, para llenar el
 * cupo, los demás de menos niveles a más.
 *
 * @param {string[]} names nombres vistos en CT
 * @param {string} domain dominio auditado
 * @returns {string[]}
 */
export function selectMailSubdomains(names, domain, max = MAX_MAIL_SUBDOMAINS) {
    const base = String(domain || '').toLowerCase().replace(/\.$/, '');
    const seen = new Set();
    const candidates = [];
    for (const raw of names || []) {
        const name = String(raw).trim().toLowerCase().replace(/\.$/, '');
        if (!name || name.includes('*') || name === base || seen.has(name)) continue;
        if (!isSameOrSubdomain(name, base)) continue;
        seen.add(name);
        candidates.push(name);
    }
    const rank = (name) => (SENDING_LABELS.includes(name.split('.')[0]) ? 0 : 1);
    const depth = (name) => name.split('.').length;
    candidates.sort((a, b) => (rank(a) - rank(b)) || (depth(a) - depth(b)) || a.localeCompare(b));
    return candidates.slice(0, max);
}

/**
 * Lee lo que devolvieron las consultas de un subdominio.
 *
 * @param {string} name
 * @param {{ spf: string|null, mx: string[], dmarc: object|null, dmarcUnavailable?: boolean }} data
 *        `dmarc` es la salida de discoverDmarcPolicy (con su herencia por `sp`). Si su
 *        consulta falló, `dmarcUnavailable`: la política queda 'unknown' y no se acusa de
 *        nada (un fallo de DNS no es un "sin DMARC").
 * @returns {{ name, sends: boolean, receives: boolean, spf: string|null, policy: string,
 *   inherited: boolean, spoofable: boolean|null }}
 */
export function classifyMailSubdomain(name, { spf = null, mx = [], dmarc = null, dmarcUnavailable = false, cname = null, cnameNxdomain = false } = {}) {
    // `v=spf1 -all` (o sin mecanismos) declara que NO envía: no cuenta como remitente.
    const sends = !!spf && !/^v=spf1(\s+-all)?\s*$/i.test(spf.trim());
    const receives = (mx || []).length > 0;
    const takeover = detectTakeover(cname, cnameNxdomain);
    const spfSummary = summarizeSubdomainSpf(spf);
    const extra = {
        cname: takeover.cname,
        danglingCname: takeover.danglingCname,
        takeoverProvider: takeover.takeoverProvider,
        takeoverState: takeover.takeoverState,
        spfServices: spfSummary.services,
        spfQualifier: spfSummary.qualifier
    };
    if (dmarcUnavailable) {
        return { name, sends, receives, spf: spf || null, policy: 'unknown', inherited: false, spoofable: null, ...extra };
    }
    let policy = 'none';
    let enforced = false;
    if (dmarc && dmarc.record && !(dmarc.multiple && dmarc.source === 'author')) {
        const ev = evaluateDmarc(parseDMARC(dmarc.record), { source: dmarc.source || 'author', isOrgDomain: false });
        if (ev) {
            policy = ev.effective.floor;
            enforced = ev.processing === 'full' && ev.effective.floor !== 'none';
        }
    }
    return {
        name,
        sends,
        receives,
        spf: spf || null,
        policy,
        inherited: !!(dmarc && dmarc.inherited),
        spoofable: !enforced,
        ...extra
    };
}
