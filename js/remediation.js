// remediation.js
// Registros de corrección para el anexo del informe exportado: a partir de lo observado,
// los registros DNS (y el fichero de política MTA-STS) que dejarían el dominio bien
// configurado, listos para copiar. Lógica pura, sin red: trabaja sobre el result.
//
// Cada propuesta es honesta sobre lo que no puede saber desde fuera: qué servicios envían
// en nombre del dominio, o qué buzón debe recibir los informes. Lo que es un ejemplo va
// marcado como tal en su nota.
import { checkMtaStsMxCoverage } from './parsers.js';
import { routableMxRecords } from './analyzer.js';

const TXT_CHUNK = 255;
const SPF_LOOKUP_LIMIT = 10;
const MTA_STS_MAX_AGE = 604800;

/**
 * @typedef {object} Remediation
 * @property {string} id      identificador estable de la propuesta
 * @property {string} host    nombre DNS (o URL, para el fichero MTA-STS)
 * @property {'TXT'|'HTTPS'} type
 * @property {string} value   el valor a publicar (TXT ya partido en cadenas si hace falta)
 * @property {Array<{key: string, vars?: object}>} notes  notas traducibles
 */

const note = (key, vars) => (vars ? { key, vars } : { key });

/**
 * Parte un TXT de más de 255 caracteres en cadenas por límites de mecanismo, como se
 * publica en el DNS: "parte 1" "parte 2". Devuelve el valor tal cual si cabe en una.
 */
export function splitTxt(value) {
    if (value.length <= TXT_CHUNK) return { value, split: false };
    const tokens = value.split(' ');
    const chunks = [];
    const pushChunk = (str) => {
        for (let pos = 0; pos < str.length; pos += TXT_CHUNK) {
            chunks.push(str.slice(pos, pos + TXT_CHUNK));
        }
    };
    let current = '';
    for (let i = 0; i < tokens.length; i++) {
        const token = tokens[i];
        const next = current ? `${current} ${token}` : token;
        // Todo fragmento intermedio añade un espacio final al cerrarse (`${current} `),
        // así que no puede pasar de 254 octetos o el trozo emitido mediría 256 (RFC 1035).
        const maxLen = i < tokens.length - 1 ? TXT_CHUNK - 1 : TXT_CHUNK;
        if (next.length > maxLen && current) {
            pushChunk(`${current} `);
            current = token;
        } else {
            current = next;
        }
    }
    if (current) pushChunk(current);
    return { value: chunks.map(c => `"${c}"`).join(' '), split: true };
}

const receivesMail = (result) => routableMxRecords(result.mxRecords, result.domain || '', result.dmarcOrgDomain || null).length > 0 && !result.nullMx;

// ===== DMARC =====

function dmarcRemediations(result, domain) {
    const out = [];
    const ev = result.dmarcEval || null;
    const floor = ev && ev.processing === 'full' ? ev.effective.floor : 'none';
    const partial = !!ev && (ev.testing || ev.effective.partialPct != null);
    if (floor === 'reject' && ev.enforcement && !partial) return out;

    const rua = ev && ev.rua.valid.length ? ev.rua.valid : null;
    const ruaValue = rua ? rua.join(',') : `mailto:dmarc-reports@${domain}`;
    const extras = [];
    if (ev && ev.ruf.valid.length) {
        extras.push(`ruf=${ev.ruf.valid.join(',')}`);
        // fo (cuándo se genera un informe forense) solo tiene sentido con ruf: se conserva.
        const fo = result.dmarcParsed && result.dmarcParsed.fo;
        if (fo && /^[01ds](:[01ds])*$/i.test(String(fo).trim())) extras.push(`fo=${String(fo).trim()}`);
    }
    if (ev && ev.adkim === 's') extras.push('adkim=s');
    if (ev && ev.aspf === 's') extras.push('aspf=s');
    const record = (p) => ['v=DMARC1', `p=${p}`, `rua=${ruaValue}`, ...extras].join('; ');
    const host = `_dmarc.${domain}`;

    // La escalera habitual: observar, cuarentena, rechazo. Se empieza en el peldaño que
    // aún no está dado del todo (en modo prueba o con pct parcial, el actual se repite
    // sin esas etiquetas).
    if (floor === 'none') {
        out.push({ id: 'dmarc_monitor', host, type: 'TXT', value: record('none'), notes: [note('rem_dmarc_monitor')] });
    }
    if (floor === 'none' || (floor === 'quarantine' && partial)) {
        out.push({ id: 'dmarc_quarantine', host, type: 'TXT', value: record('quarantine'), notes: [note('rem_dmarc_quarantine')] });
    }
    // El paso final. Sin sp ni np: por defecto heredan p, así que el rechazo cubre también
    // los subdominios y los nombres inexistentes.
    const weakChildren = floor === 'reject' && !partial && !ev.enforcement;
    out.push({ id: 'dmarc_reject', host, type: 'TXT', value: record('reject'), notes: [note(weakChildren ? 'rem_dmarc_subdomains' : 'rem_dmarc_reject')] });
    // El buzón inventado se avisa una vez, en el primer registro que se propone.
    if (!rua) out[0].notes.push(note('rem_example_mailbox'));
    return out;
}

function dmarcExternalAuthRemediations(result, domain) {
    const policyDomain = result.dmarcPolicyDomain || domain;
    return (result.dmarcExternalAuth || [])
        .filter(a => a.authorized === false)
        .map(a => ({
            id: `dmarc_external_${a.destDomain}`,
            host: `${policyDomain}._report._dmarc.${a.destDomain}`,
            type: 'TXT',
            value: 'v=DMARC1',
            notes: [note('rem_dmarc_external', { dest: a.destDomain, domain: policyDomain })]
        }));
}

// ===== SPF =====

// El include del proveedor del buzón, para la plantilla de un dominio sin SPF.
function providerInclude(result) {
    const platform = result.mailHosting && result.mailHosting.platform;
    const provider = String(result.provider || '');
    if (platform === 'm365' || /microsoft|office 365|outlook/i.test(provider)) return 'include:spf.protection.outlook.com';
    if (platform === 'google' || /google/i.test(provider)) return 'include:_spf.google.com';
    return 'mx';
}

const isAllToken = (tok) => /^[+\-~?]?all$/i.test(tok);

/**
 * Las IP de un subárbol SPF si se puede aplanar entero: solo ip4/ip6 e includes que a su
 * vez se pueden aplanar. Cualquier a/mx/ptr/exists/redirect exige resolver en el momento
 * de la evaluación y lo hace no aplanable (null).
 */
function flattenTree(tree) {
    if (!tree || tree.error || !tree.record) return null;
    const ips = [];
    for (const tok of tree.record.split(/\s+/).slice(1)) {
        const t = tok.replace(/^[+]/, '').toLowerCase();
        if (isAllToken(tok) || t.startsWith('exp=')) continue;
        if (t.startsWith('ip4:') || t.startsWith('ip6:')) {
            if (/^[-~?]/.test(tok)) return null; // un -ip4 no se puede trasladar tal cual
            ips.push(t);
            continue;
        }
        if (t.startsWith('include:')) {
            const child = (tree.children || []).find(c => c.type === 'include' && c.target === t.slice(8));
            const nested = child ? flattenTree(child.tree) : null;
            if (!nested) return null;
            ips.push(...nested);
            continue;
        }
        return null;
    }
    return ips;
}

function spfRemediations(result, domain) {
    const spfData = result.spfData || {};
    const records = spfData.records && spfData.records.length ? spfData.records : (result.spfRaw ? [result.spfRaw] : []);
    const host = domain;

    if (!records.length) {
        if (!receivesMail(result) && !(result.spfServices || []).length) {
            return [{ id: 'spf_none', host, type: 'TXT', value: 'v=spf1 -all', notes: [note('rem_spf_none_nomail')] }];
        }
        return [{ id: 'spf_none', host, type: 'TXT', value: `v=spf1 ${providerInclude(result)} ~all`, notes: [note('rem_spf_none')] }];
    }

    const notes = [];
    let tokens;
    const mergedMultiple = records.length > 1;
    if (mergedMultiple) {
        // Fusión: los mecanismos de todos, sin repetir, y el `all` más estricto.
        const all = records.flatMap(r => r.split(/\s+/).slice(1));
        const qualifiers = all.filter(isAllToken).map(a => (/^[-~?+]/.test(a) ? a[0] : '+'));
        const strictest = qualifiers.includes('-') ? '-all' : '~all';
        tokens = [...new Set(all.filter(tok => !isAllToken(tok) && !/^redirect=/i.test(tok)))];
        tokens.push(strictest);
        notes.push(note('rem_spf_merge'));
    } else {
        tokens = records[0].split(/\s+/).slice(1).filter(Boolean);
    }

    const tree = result.spfTree;
    let savedLookups = 0;

    // 1. Mecanismo obsoleto `ptr` (RFC 7208 §5.5): lento, poco fiable y desaconsejado.
    const isPtrToken = (tok) => /^[+\-~?]?ptr(?::|$)/i.test(tok);
    const ptrCount = tokens.filter(isPtrToken).length;
    if (ptrCount > 0) {
        tokens = tokens.filter(tok => !isPtrToken(tok));
        savedLookups += ptrCount;
        notes.push(note('rem_spf_ptr'));
    }

    // 2. Términos inalcanzables después del primer `all` (y `all` duplicados, RFC 7208 §5.1).
    // No se mueven delante de `all` a ciegas porque hoy no autorizan nada y moverlos abriría
    // el envío sin revisión: se retiran y se listan en la nota para que quien administra
    // decida si alguno debía ir antes del `all`.
    const firstAll = tokens.findIndex(isAllToken);
    if (firstAll >= 0 && firstAll < tokens.length - 1) {
        const removedAfterAll = [];
        tokens = tokens.filter((tok, idx) => {
            if (idx <= firstAll) return true;
            // `exp=` es un modificador posicionalmente independiente (RFC 7208 §6.2).
            if (/^exp=/i.test(tok)) return true;
            removedAfterAll.push(tok);
            return false;
        });
        if (removedAfterAll.length > 0) {
            notes.push(note('rem_spf_after_all', { terms: removedAfterAll.join(', ') }));
        }
    }

    // 3. `include:` duplicados en el registro: gastan consultas DNS para evaluar dos veces lo mismo.
    const seenIncludes = new Set();
    const dupIncludes = [];
    tokens = tokens.filter((tok) => {
        const clean = tok.replace(/^[+]/, '').toLowerCase();
        if (!clean.startsWith('include:')) return true;
        const target = clean.slice(8);
        if (!target) return true;
        if (seenIncludes.has(target)) {
            dupIncludes.push(target);
            const child = ((tree && tree.children) || []).find(c => c.type === 'include' && c.target === target);
            savedLookups += 1 + ((child && child.tree && child.tree.lookups) || 0);
            return false;
        }
        seenIncludes.add(target);
        return true;
    });
    if (dupIncludes.length > 0 && !mergedMultiple) {
        notes.push(note('rem_spf_dupes', { targets: [...new Set(dupIncludes)].join(', ') }));
    }

    // 4. include rotos (su destino no publica SPF): PermError para cualquier receptor.
    const broken = ((tree && tree.children) || [])
        .filter(c => (c.type === 'include' || c.type === 'redirect') && c.tree && c.tree.error === 'no_spf_record')
        .map(c => c.target);
    if (broken.length) {
        tokens = tokens.filter(tok => {
            const t = tok.replace(/^[+\-~?]/, '').toLowerCase();
            return !broken.some(b => t === `include:${b}` || t === `redirect=${b}`);
        });
        savedLookups += broken.length;
        notes.push(note('rem_spf_broken', { targets: broken.join(', ') }));
    }

    // 5. Sin `all`, o con uno que deja pasar a cualquiera.
    const allIdx = tokens.findIndex(isAllToken);
    const allTok = allIdx >= 0 ? tokens[allIdx] : null;
    if (!allTok || /^[+?]?all$/i.test(allTok)) {
        if (allIdx >= 0) tokens.splice(allIdx, 1);
        tokens.push('~all');
        notes.push(note('rem_spf_all'));
    }

    // 6. Más de 10 consultas: se aplanan los include más caros que se puedan aplanar.
    const rawLookups = typeof result.spfLookups === 'number' ? result.spfLookups : (tree ? tree.lookups : 0);
    const lookups = Math.max(0, rawLookups - savedLookups);
    if (lookups > SPF_LOOKUP_LIMIT && tree) {
        const candidates = (tree.children || [])
            .filter(c => c.type === 'include' && c.tree && !broken.includes(c.target))
            .map(c => ({ target: c.target, cost: 1 + (c.tree.lookups || 0), ips: flattenTree(c.tree) }))
            .filter(c => c.ips && c.ips.length)
            .sort((a, b) => b.cost - a.cost);
        let remaining = lookups;
        const flattened = [];
        for (const c of candidates) {
            if (remaining <= SPF_LOOKUP_LIMIT) break;
            const idx = tokens.findIndex(tok => tok.replace(/^[+]/, '').toLowerCase() === `include:${c.target}`);
            if (idx < 0) continue;
            tokens.splice(idx, 1, ...c.ips.filter(ip => !tokens.includes(ip)));
            remaining -= c.cost;
            flattened.push(c.target);
        }
        if (flattened.length) notes.push(note('rem_spf_flatten', { lookups: rawLookups, targets: flattened.join(', ') }));
        if (remaining > SPF_LOOKUP_LIMIT) notes.push(note('rem_spf_flatten_partial'));
    }

    if (!notes.length) return [];
    const { value, split } = splitTxt(['v=spf1', ...tokens].join(' '));
    if (split) notes.push(note('rem_split_note'));
    return [{ id: 'spf_fix', host, type: 'TXT', value, notes }];
}

// ===== MTA-STS y TLS-RPT =====

const policyFile = (mode, mxHosts) => [
    'version: STSv1',
    `mode: ${mode}`,
    ...mxHosts.map(h => `mx: ${h}`),
    `max_age: ${MTA_STS_MAX_AGE}`
].join('\n');

const policyId = (now) => {
    const d = new Date(now);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}01`;
};

function mtaStsRemediations(result, domain, now) {
    if (!receivesMail(result)) return [];
    const mxHosts = routableMxRecords(result.mxRecords, domain, result.dmarcOrgDomain || null).map(r => r.host);
    const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
    const txt = { id: 'mtasts_txt', host: `_mta-sts.${domain}`, type: 'TXT', value: `v=STSv1; id=${policyId(now)}`, notes: [note('rem_mtasts_txt')] };
    const file = (mode, key) => ({ id: 'mtasts_file', host: url, type: 'HTTPS', value: policyFile(mode, mxHosts), notes: [note(key)] });

    const sts = result.mtaSts;
    if (!sts) return [txt, file('testing', 'rem_mtasts_testing')];
    const policy = sts.policy || {};
    // El host de la política ni siquiera resuelve: hay que publicarla.
    if (policy.validationReason === 'host_missing') return [file('testing', 'rem_mtasts_testing')];
    const parsed = policy.parsed;
    // Sin la política descargada (lo normal: por privacidad, por defecto no se contacta con
    // el dominio auditado) no se sabe qué corregir.
    if (!parsed || !policy.fetchOk) return [];

    const mode = String(parsed.mode || '').toLowerCase();
    const coverage = checkMtaStsMxCoverage(parsed.mx || [], mxHosts);
    const maxAge = parseInt(parsed.max_age, 10);
    const needsFix = coverage.uncovered.length > 0 || !(maxAge >= MTA_STS_MAX_AGE);
    if (needsFix) return [txt, file(mode === 'enforce' ? 'enforce' : 'testing', 'rem_mtasts_fix')];
    if (mode === 'testing') return [txt, file('enforce', 'rem_mtasts_enforce')];
    return [];
}

function tlsRptRemediations(result, domain) {
    if (!receivesMail(result) || result.tlsRpt) return [];
    return [{
        id: 'tlsrpt',
        host: `_smtp._tls.${domain}`,
        type: 'TXT',
        value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}`,
        notes: [note('rem_tlsrpt'), note('rem_example_mailbox')]
    }];
}

/**
 * Registros de corrección para el dominio auditado, en el orden en que conviene aplicarlos.
 * Vacío si no hay nada que corregir en lo evaluado.
 *
 * @param {object} result  el result del análisis
 * @param {string} domain  el dominio auditado
 * @param {{ now?: number }} [opts] `now` fija la fecha del id de MTA-STS (tests)
 * @returns {Remediation[]}
 */
export function buildRemediation(result, domain, { now = Date.now() } = {}) {
    if (!result || !domain) return [];
    return [
        ...dmarcRemediations(result, domain),
        ...dmarcExternalAuthRemediations(result, domain),
        ...spfRemediations(result, domain),
        ...mtaStsRemediations(result, domain, now),
        ...tlsRptRemediations(result, domain)
    ];
}
