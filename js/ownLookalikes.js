// ownLookalikes.js
// Dominios parecidos que el usuario ha marcado como propios. Las señales públicas no
// siempre bastan para verlo (una marca con el correo repartido entre dos proveedores no
// comparte MX ni NS), y quien analiza sí lo sabe. Se guardan solo en este navegador, por
// dominio analizado: { "acme.com": ["acme.net"] }.
const STORAGE_KEY = 'esc_own_lookalikes';

function read() {
    try {
        const all = JSON.parse(localStorage.getItem(STORAGE_KEY));
        return all && typeof all === 'object' && !Array.isArray(all) ? all : {};
    } catch {
        return {}; // sin almacenamiento o con el contenido corrupto: nada marcado
    }
}

const listOf = (all, base) => (Object.hasOwn(all, base) && Array.isArray(all[base]) ? all[base] : []);

/** Pone `markedOwn` en los parecidos marcados para `lookalike.base`. Devuelve `lookalike`. */
export function applyOwnMarks(lookalike) {
    const own = new Set(listOf(read(), lookalike.base));
    for (const f of lookalike.found) f.markedOwn = own.has(f.domain);
    return lookalike;
}

/** Marca o desmarca un parecido como propio, en el resultado y en este navegador. */
export function toggleOwnMark(lookalike, domain) {
    const entry = lookalike.found.find(f => f.domain === domain);
    if (!entry) return;
    entry.markedOwn = !entry.markedOwn;
    const all = read();
    const list = listOf(all, lookalike.base).filter(d => d !== domain);
    if (entry.markedOwn) list.push(domain);
    if (list.length) all[lookalike.base] = list;
    else delete all[lookalike.base];
    try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(all));
    } catch {
        /* modo privado o cuota agotada: la marca vale para este análisis */
    }
}
