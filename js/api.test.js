import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { queryDNS, getMX, getSPF, getDMARC, getDKIM, getSPFLookupTree, checkRBL, getDNSSEC, checkDomainExists, checkDMARCExternalAuth, fetchMTASTSPolicyFile, clearDnsCache, reverseIpForDns, getAutodiscover, getIpIntel, getDkimSelectorChain, discoverDmarcPolicy, isDmarcRecord, isDkimKeyRecord, getMTASTS, getTLSRPT, getDANE, checkLookalikes, checkMailSubdomains, getEntraTenant, getHostNetworkInfo, isNonRoutableIp } from './api.js';
import { saveSettings, resetSettingsCache, DEFAULT_SETTINGS } from './settings.js';

// Mock de fetch que responde con JSON con forma DoH según (name, type) de la query.
function fetchMock(handler) {
    return vi.fn(async (url) => {
        const u = new URL(url);
        const name = u.searchParams.get('name');
        const type = u.searchParams.get('type');
        return { ok: true, status: 200, json: async () => handler(name, type) };
    });
}

describe('queryDNS (validación del Status DoH)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('hace fallback a Cloudflare cuando Google devuelve SERVFAIL (Status 2)', async () => {
        global.fetch = vi.fn(async (url) => {
            const isGoogle = String(url).startsWith('https://dns.google/');
            return {
                ok: true,
                status: 200,
                json: async () => isGoogle
                    ? { Status: 2 }
                    : { Status: 0, Answer: [{ type: 16, data: '"v=spf1 -all"' }] }
            };
        });
        const data = await queryDNS('broken.example', 'TXT');
        expect(data.Status).toBe(0);
        expect(data.Answer).toHaveLength(1);
        expect(global.fetch).toHaveBeenCalledTimes(2);
    });

    it("lanza code 'servfail' si ambos resolvers fallan, sin cachear el fallo", async () => {
        let mode = 'fail';
        global.fetch = vi.fn(async () => ({
            ok: true,
            status: 200,
            json: async () => mode === 'fail' ? { Status: 2 } : { Status: 0, Answer: [] }
        }));
        await expect(queryDNS('servfail.example', 'TXT')).rejects.toMatchObject({ code: 'servfail' });
        // El fallo no queda cacheado: cuando el resolver se recupera, la misma consulta funciona.
        mode = 'ok';
        const data = await queryDNS('servfail.example', 'TXT');
        expect(data.Status).toBe(0);
    });

    it('NXDOMAIN (Status 3) sigue siendo una respuesta concluyente, no un error', async () => {
        global.fetch = fetchMock(() => ({ Status: 3 }));
        const data = await queryDNS('nope.example', 'TXT');
        expect(data.Status).toBe(3);
        expect(global.fetch).toHaveBeenCalledTimes(1);
    });
});

describe('queryDNS (caché TTL)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('cachea la respuesta: dos llamadas secuenciales = 1 fetch', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [] }));
        await queryDNS('cache.example', 'TXT');
        await queryDNS('cache.example', 'TXT');
        expect(global.fetch).toHaveBeenCalledTimes(1);
    });

    it('clearDnsCache invalida la caché: vuelve a consultar', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [] }));
        await queryDNS('cache.example', 'TXT');
        clearDnsCache();
        await queryDNS('cache.example', 'TXT');
        expect(global.fetch).toHaveBeenCalledTimes(2);
    });
});

describe('fetchMTASTSPolicyFile', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('rechaza una política redirigida (RFC 8461 §3.3)', async () => {
        global.fetch = vi.fn(async () => ({ type: 'opaqueredirect', status: 0, ok: false, text: async () => '' }));
        const r = await fetchMTASTSPolicyFile('ex.com');
        expect(r.validationReason).toBe('redirect_not_allowed');
        expect(r.valid).toBe(false);
    });

    it('usa el código HTTP real del proxy allorigins (404 → fetch_failed)', async () => {
        saveSettings({ allowCorsProxy: true });
        global.fetch = vi.fn(async (url) => {
            if (String(url).includes('allorigins')) {
                return { ok: true, status: 200, json: async () => ({ contents: 'Not Found', status: { http_code: 404 } }) };
            }
            // Fetch directo falla (CORS) → cae al proxy.
            throw new TypeError('Failed to fetch');
        });
        const r = await fetchMTASTSPolicyFile('ex.com');
        expect(r.httpStatus).toBe(404);
        expect(r.validationReason).toBe('fetch_failed');
        saveSettings({ allowCorsProxy: DEFAULT_SETTINGS.allowCorsProxy });
    });

    it('sin el proxy activado no envía el dominio a un tercero', async () => {
        resetSettingsCache();
        const calls = [];
        global.fetch = vi.fn(async (url) => {
            calls.push(String(url));
            throw new TypeError('Failed to fetch');
        });
        const r = await fetchMTASTSPolicyFile('ex.com');
        expect(r.validationReason).toBe('fetch_failed');
        expect(calls.some(u => u.includes('allorigins'))).toBe(false);
    });
});

describe('resolver DoH configurable', () => {
    beforeEach(() => { clearDnsCache(); resetSettingsCache(); });
    afterEach(() => { vi.restoreAllMocks(); saveSettings({ ...DEFAULT_SETTINGS }); resetSettingsCache(); });

    it('usa Google por defecto y cae a los demás si falla', async () => {
        const hosts = [];
        global.fetch = vi.fn(async (url) => {
            hosts.push(new URL(String(url)).host);
            if (hosts.length === 1) throw new TypeError('boom');
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        await queryDNS('ex.com', 'TXT');
        expect(hosts[0]).toBe('dns.google');
        expect(hosts.length).toBeGreaterThan(1);
    });

    it('respeta el resolver elegido como primario', async () => {
        saveSettings({ resolver: 'quad9' });
        const hosts = [];
        global.fetch = vi.fn(async (url) => {
            hosts.push(new URL(String(url)).host);
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        await queryDNS('ex.com', 'TXT');
        expect(hosts[0]).toContain('quad9');
    });

    it('un resolver propio no cae a resolvers públicos (el dominio no sale de tu red)', async () => {
        saveSettings({ resolver: 'custom', customResolverUrl: 'https://dns.interno.local/resolve' });
        const hosts = [];
        global.fetch = vi.fn(async (url) => {
            hosts.push(new URL(String(url)).host);
            throw new TypeError('boom');
        });
        await expect(queryDNS('ex.com', 'TXT')).rejects.toMatchObject({ code: 'network' });
        expect(hosts).toEqual(['dns.interno.local']);
    });
});

describe('queryDNS (deduplicación en vuelo)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('reutiliza la misma promesa para consultas idénticas concurrentes', async () => {
        let calls = 0;
        global.fetch = vi.fn(async () => {
            calls++;
            await Promise.resolve();
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        const [a, b] = await Promise.all([queryDNS('x.example', 'TXT'), queryDNS('x.example', 'TXT')]);
        expect(a).toBe(b);
        expect(calls).toBe(1);
    });
});

describe('queryDNS (cola: topes por zona y global)', () => {
    beforeEach(() => { clearDnsCache(); resetSettingsCache(); saveSettings({ ...DEFAULT_SETTINGS }); });
    afterEach(() => vi.restoreAllMocks());

    // Mock que cuenta las consultas en vuelo, en total y por zona (la zona del nombre
    // consultado, igual que la calcula la cola).
    function countingFetch(zoneOf) {
        const state = { active: 0, max: 0, perZone: new Map(), maxPerZone: new Map() };
        global.fetch = vi.fn(async (url) => {
            const zone = zoneOf(new URL(String(url)).searchParams.get('name'));
            state.active++;
            state.max = Math.max(state.max, state.active);
            const now = (state.perZone.get(zone) || 0) + 1;
            state.perZone.set(zone, now);
            state.maxPerZone.set(zone, Math.max(state.maxPerZone.get(zone) || 0, now));
            await new Promise(r => setTimeout(r, 5));
            state.active--;
            state.perZone.set(zone, state.perZone.get(zone) - 1);
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        return state;
    }

    // Un análisis real dispara ~120 consultas en picos de 40 simultáneas, y los
    // autoritativos frágiles responden SERVFAIL a parte de la ráfaga. El tope POR ZONA
    // es la razón de ser de la cola, así que se fija aquí.
    it('nunca supera 6 consultas en vuelo contra una misma zona', async () => {
        const state = countingFetch(() => 'zona.example');
        // 40 nombres DISTINTOS de la misma zona: con el mismo nombre la deduplicación en
        // vuelo los colapsaría en una sola consulta y el test no probaría nada.
        await Promise.all(Array.from({ length: 40 }, (_, i) => queryDNS(`h${i}.zona.example`, 'TXT')));
        // Exactamente 6, no "como mucho 6": así el test también detecta que la zona se
        // aproveche entera y no se serialice de más.
        expect(state.maxPerZone.get('zona.example')).toBe(6);
        expect(global.fetch).toHaveBeenCalledTimes(40);
    });

    it('entre zonas distintas el techo es el global de 16', async () => {
        const state = countingFetch(name => name);
        await Promise.all(Array.from({ length: 40 }, (_, i) => queryDNS(`h${i}.example`, 'TXT')));
        expect(state.max).toBe(16);
        expect(global.fetch).toHaveBeenCalledTimes(40);
    });

    it('una zona saturada no frena a las demás (sin bloqueo en cabeza de cola)', async () => {
        let abrir;
        const puerta = new Promise(r => { abrir = r; });
        global.fetch = vi.fn(async (url) => {
            if (new URL(String(url)).searchParams.get('name').endsWith('.lenta.example')) await puerta;
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        // 10 consultas de una zona bloqueada: 6 en vuelo y 4 en cola por delante…
        const lentas = Array.from({ length: 10 }, (_, i) => queryDNS(`l${i}.lenta.example`, 'TXT'));
        try {
            // …y aun así otra zona responde: la cola salta a quien sí tiene sitio.
            await expect(queryDNS('rapida.example', 'TXT')).resolves.toBeTruthy();
        } finally {
            abrir(); // imprescindible: si no, los huecos se filtrarían al siguiente test
        }
        await Promise.all(lentas);
    });

    it('un acierto de caché no pide turno: responde con la zona saturada', async () => {
        // Fija el ORDEN dentro de queryDNS: si la comprobación de caché se moviera detrás
        // de la cola, esta consulta ya resuelta se quedaría esperando detrás de las 6
        // bloqueadas de su misma zona y el test moriría por timeout.
        let abrir;
        const puerta = new Promise(r => { abrir = r; });
        global.fetch = vi.fn(async (url) => {
            if (new URL(String(url)).searchParams.get('name') !== 'cacheada.zona.example') await puerta;
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        await queryDNS('cacheada.zona.example', 'TXT');
        const bloqueadas = Array.from({ length: 6 }, (_, i) => queryDNS(`b${i}.zona.example`, 'TXT'));
        try {
            await expect(queryDNS('cacheada.zona.example', 'TXT')).resolves.toBeTruthy();
        } finally {
            abrir();
        }
        await Promise.all(bloqueadas);
    });

    it('las sondas void encadenadas (A→AAAA) tampoco bloquean la zona', async () => {
        // _probeVoidLookup consulta A y, si viene vacía, AAAA: DNS dependiente EN SERIE.
        // Si el turno envolviera la sonda entera en vez de cada consulta, 6 sondas
        // reteniendo turno y necesitando un séptimo se bloquearían entre ellas. Todas son
        // de la misma zona, así que topan con el límite por zona.
        const mecanismos = Array.from({ length: 10 }, (_, i) => `a:h${i}.zona.com`).join(' ');
        global.fetch = fetchMock((name, type) => {
            if (type === 'TXT' && name === 'zona.com') {
                return { Status: 0, Answer: [{ type: 16, data: `"v=spf1 ${mecanismos} -all"` }] };
            }
            return { Status: 0 }; // A y AAAA vacías: todas void
        });
        const tree = await getSPFLookupTree('zona.com');
        expect(tree.children.filter(c => c.void === true)).toHaveLength(10);
    });

    it('el árbol SPF recursivo no se bloquea con la piscina llena', async () => {
        // Regresión del riesgo de deadlock: si un nodo padre retuviera su hueco mientras
        // espera a los includes hijos, una cadena más profunda que la piscina no
        // terminaría nunca. La cadena tiene 8 niveles y la piscina 6.
        global.fetch = fetchMock((name, type) => {
            if (type !== 'TXT') return { Status: 0 };
            const m = name.match(/^n(\d+)\.example$/);
            if (m) {
                const i = Number(m[1]);
                const rec = i < 8 ? `v=spf1 include:n${i + 1}.example -all` : 'v=spf1 -all';
                return { Status: 0, Answer: [{ type: 16, data: `"${rec}"` }] };
            }
            return { Status: 0 };
        });
        // Se satura la piscina con consultas lentas en paralelo al árbol.
        const ruido = Array.from({ length: 20 }, (_, i) => queryDNS(`ruido${i}.example`, 'A'));
        const tree = await getSPFLookupTree('n0.example');
        await Promise.all(ruido);
        expect(JSON.stringify(tree)).toContain('n8.example');
    });

    it('…ni cuando toda la cadena y el ruido son de la MISMA zona', async () => {
        // La variante peligrosa con el tope por zona: un árbol SPF es casi siempre de una
        // sola zona, así que es esa zona (6 huecos) la que no puede quedar retenida.
        global.fetch = fetchMock((name, type) => {
            if (type !== 'TXT') return { Status: 0 };
            const m = name.match(/^n(\d+)\.zona\.example$/);
            if (m) {
                const i = Number(m[1]);
                const rec = i < 8 ? `v=spf1 include:n${i + 1}.zona.example -all` : 'v=spf1 -all';
                return { Status: 0, Answer: [{ type: 16, data: `"${rec}"` }] };
            }
            return { Status: 0 };
        });
        const ruido = Array.from({ length: 20 }, (_, i) => queryDNS(`ruido${i}.zona.example`, 'A'));
        const tree = await getSPFLookupTree('n0.zona.example');
        await Promise.all(ruido);
        expect(JSON.stringify(tree)).toContain('n8.zona.example');
    });
});

describe('queryDNS (cola: prioridad y cancelación)', () => {
    beforeEach(() => { clearDnsCache(); resetSettingsCache(); saveSettings({ ...DEFAULT_SETTINGS }); });
    afterEach(() => vi.restoreAllMocks());

    // Fetch que retiene cada consulta hasta abrir su puerta, y anota el orden en que se
    // piden los nombres.
    function gatedFetch() {
        const order = [];
        let abrir;
        const puerta = new Promise(r => { abrir = r; });
        global.fetch = vi.fn(async (url) => {
            order.push(new URL(String(url)).searchParams.get('name'));
            await puerta;
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        return { order, abrir };
    }

    // Llena la zona `zona.example` (6 huecos) para que lo siguiente de esa zona espere.
    const llenarZona = () => Array.from({ length: 6 }, (_, i) => queryDNS(`f${i}.zona.example`, 'TXT'));

    it("lo 'high' pasa por delante de lo 'low' que llegó antes", async () => {
        const { order, abrir } = gatedFetch();
        const llenas = llenarZona();
        const baja = queryDNS('baja.zona.example', 'TXT', { priority: 'low' });
        const alta = queryDNS('alta.zona.example', 'TXT');
        abrir();
        await Promise.all([...llenas, baja, alta]);
        expect(order.indexOf('alta.zona.example')).toBeLessThan(order.indexOf('baja.zona.example'));
    });

    it("una consulta 'high' sube de prioridad a la misma consulta 'low' pendiente", async () => {
        const { order, abrir } = gatedFetch();
        const llenas = llenarZona();
        const otraBaja = queryDNS('otra.zona.example', 'TXT', { priority: 'low' });
        const baja = queryDNS('subida.zona.example', 'TXT', { priority: 'low' });
        // Misma consulta, ahora la espera alguien de primer plano: adelanta a `otra`.
        const alta = queryDNS('subida.zona.example', 'TXT');
        abrir();
        await Promise.all([...llenas, otraBaja, baja, alta]);
        expect(order.indexOf('subida.zona.example')).toBeLessThan(order.indexOf('otra.zona.example'));
        expect(order.filter(n => n === 'subida.zona.example')).toHaveLength(1);
    });

    it('lo de segundo plano nunca ocupa más de 10 huecos', async () => {
        let active = 0, max = 0;
        global.fetch = vi.fn(async () => {
            active++;
            max = Math.max(max, active);
            await new Promise(r => setTimeout(r, 5));
            active--;
            return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
        });
        await Promise.all(Array.from({ length: 30 }, (_, i) => queryDNS(`b${i}.example`, 'TXT', { priority: 'low' })));
        expect(max).toBe(10);
    });

    it('cancelar una consulta en cola la retira sin llegar a pedirla', async () => {
        const { order, abrir } = gatedFetch();
        const llenas = llenarZona();
        const ctrl = new AbortController();
        const cancelada = queryDNS('cancelada.zona.example', 'TXT', { signal: ctrl.signal });
        ctrl.abort();
        await expect(cancelada).rejects.toMatchObject({ name: 'AbortError', code: 'aborted' });
        abrir();
        await Promise.all(llenas);
        expect(order).not.toContain('cancelada.zona.example');
    });

    it('si dos esperan la misma consulta y uno cancela, el otro la recibe', async () => {
        const { order, abrir } = gatedFetch();
        const llenas = llenarZona();
        const ctrl = new AbortController();
        const a = queryDNS('compartida.zona.example', 'TXT', { signal: ctrl.signal });
        const b = queryDNS('compartida.zona.example', 'TXT');
        ctrl.abort();
        await expect(a).rejects.toMatchObject({ code: 'aborted' });
        abrir();
        await expect(b).resolves.toMatchObject({ Status: 0 });
        await Promise.all(llenas);
        expect(order.filter(n => n === 'compartida.zona.example')).toHaveLength(1);
    });

    it('una señal ya cancelada no pide nada ni deja la consulta colgada', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [] }));
        const ctrl = new AbortController();
        ctrl.abort();
        await expect(queryDNS('x.example', 'TXT', { signal: ctrl.signal })).rejects.toMatchObject({ code: 'aborted' });
        expect(global.fetch).not.toHaveBeenCalled();
        // Nada a medias en la deduplicación: la siguiente petición sale a la red.
        await expect(queryDNS('x.example', 'TXT')).resolves.toMatchObject({ Status: 0 });
        expect(global.fetch).toHaveBeenCalledTimes(1);
    });

    it('cancelar durante la espera del reintento evita la segunda ronda', async () => {
        global.fetch = fetchMock(() => ({ Status: 2 }));
        const ctrl = new AbortController();
        const p = queryDNS('caida.example', 'TXT', { signal: ctrl.signal });
        // La primera ronda (dos SERVFAIL cortan la cadena) termina y empieza la espera
        // de 300 ms.
        await vi.waitFor(() => expect(global.fetch).toHaveBeenCalledTimes(2));
        ctrl.abort();
        await expect(p).rejects.toMatchObject({ code: 'aborted' });
        await new Promise(r => setTimeout(r, 400));
        expect(global.fetch).toHaveBeenCalledTimes(2);
    });
});

describe('queryDNS (reintento ante SERVFAIL)', () => {
    beforeEach(() => { clearDnsCache(); resetSettingsCache(); saveSettings({ ...DEFAULT_SETTINGS }); });
    afterEach(() => vi.restoreAllMocks());

    it('reintenta una vez y acierta si la zona se recupera', async () => {
        // Comportamiento real medido en una zona alojada en worldnic.com: el SERVFAIL es transitorio y el
        // subconjunto de consultas que falla cambia en cada pasada.
        let vuelta = 0;
        global.fetch = vi.fn(async () => {
            vuelta++;
            // Las 3 primeras (la cadena entera de resolvers) fallan; a partir de ahí, bien.
            return { ok: true, status: 200, json: async () => vuelta <= 3 ? { Status: 2 } : { Status: 0, Answer: [] } };
        });
        const data = await queryDNS('flaky.example', 'TXT');
        expect(data.Status).toBe(0);
        expect(vuelta).toBe(4); // 3 de la primera cadena + 1 acierto en el reintento
    });

    it("lo de segundo plano ('low') no reintenta: un SERVFAIL lo deja sin resolver a la primera", async () => {
        global.fetch = fetchMock(() => ({ Status: 2 }));
        await expect(queryDNS('parecido.example', 'MX', { priority: 'low' })).rejects.toMatchObject({ code: 'servfail' });
        expect(global.fetch).toHaveBeenCalledTimes(2);
    });

    it('dos SERVFAIL bastan: no se espera al tercer resolver', async () => {
        // Quad9, con una zona rota, no contesta hasta agotar el tiempo límite: preguntarle
        // después de que Google y Cloudflare ya hayan dicho SERVFAIL solo sumaba 8 s.
        const hosts = [];
        global.fetch = vi.fn(async (url) => {
            hosts.push(new URL(String(url)).host);
            return { ok: true, status: 200, json: async () => ({ Status: 2 }) };
        });
        await expect(queryDNS('rota.example', 'PTR')).rejects.toMatchObject({ code: 'servfail' });
        expect(hosts).not.toContain('dns.quad9.net');
        expect(hosts).toEqual(['dns.google', 'cloudflare-dns.com', 'dns.google', 'cloudflare-dns.com']);
    });

    it('un fallo de red NO se reintenta: el problema es local, no de la zona', async () => {
        global.fetch = vi.fn(async () => { throw new TypeError('offline'); });
        await expect(queryDNS('sinred.example', 'TXT')).rejects.toMatchObject({ code: 'network' });
        // Una sola pasada por los tres resolvers, sin segunda ronda.
        expect(global.fetch).toHaveBeenCalledTimes(3);
    });

    it('REFUSED (RCODE 5) no se reintenta: es una negativa deliberada, no un tropiezo', async () => {
        // Caso real en checkRBL: las DNSBL rechazan las consultas que les llegan vía
        // resolver público. Reintentar da exactamente la misma respuesta, así que sería
        // 300 ms de espera por comprobación a cambio de nada.
        global.fetch = fetchMock(() => ({ Status: 5 }));
        await expect(queryDNS('refused.example', 'TXT')).rejects.toMatchObject({ code: 'servfail', rcode: 5 });
        expect(global.fetch).toHaveBeenCalledTimes(3);
    });

    it('deja de reintentar una zona ya demostrada caída (no se paga 300 ms por nombre)', async () => {
        // El detector de awareness sondea 17 selectores EN SERIE. Sin este corte, un
        // dominio con el DNS roto se llevaba +5 s de reloj para no averiguar nada.
        global.fetch = fetchMock(() => ({ Status: 2 }));
        // Primer nombre: 2 resolvers (dos SERVFAIL cortan la cadena) + espera + 2 = 4, y
        // la zona queda anotada.
        await expect(queryDNS('a._domainkey.rota.example', 'TXT')).rejects.toMatchObject({ code: 'servfail' });
        expect(global.fetch).toHaveBeenCalledTimes(4);
        // Los siguientes nombres de la MISMA zona se rinden a la primera pasada.
        await expect(queryDNS('b._domainkey.rota.example', 'TXT')).rejects.toMatchObject({ code: 'servfail' });
        expect(global.fetch).toHaveBeenCalledTimes(6);
        // Otra zona distinta conserva su reintento: el corte es por zona, no global.
        await expect(queryDNS('c.otra.example', 'TXT')).rejects.toMatchObject({ code: 'servfail' });
        expect(global.fetch).toHaveBeenCalledTimes(10);
    });

    it('con resolver propio no se reintenta (no se le dobla el tráfico a tu infra)', async () => {
        saveSettings({ resolver: 'custom', customResolverUrl: 'https://dns.interno.local/resolve' });
        global.fetch = fetchMock(() => ({ Status: 2 }));
        await expect(queryDNS('ex.com', 'TXT')).rejects.toMatchObject({ code: 'servfail' });
        expect(global.fetch).toHaveBeenCalledTimes(1);
    });
});

describe('getSPFLookupTree', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    const spfMock = (map) => fetchMock((name, type) => {
        if (type !== 'TXT') return { Status: 0 };
        const rec = map[name];
        return rec ? { Status: 0, Answer: [{ type: 16, data: `"${rec}"` }] } : { Status: 0 };
    });

    // Mock que además responde a las sondas de void lookup (A/AAAA/MX).
    const spfMockWithHosts = (spfMap, hostMap = {}) => fetchMock((name, type) => {
        if (type === 'TXT') {
            const rec = spfMap[name];
            return rec ? { Status: 0, Answer: [{ type: 16, data: `"${rec}"` }] } : { Status: 0 };
        }
        const answers = (hostMap[name] || {})[type];
        if (answers === 'nxdomain') return { Status: 3 };
        return answers ? { Status: 0, Answer: answers } : { Status: 0 };
    });

    it('marca no_spf_record cuando el destino de un include no publica SPF', async () => {
        global.fetch = spfMock({ 'ex.com': 'v=spf1 include:roto.com -all' });
        const tree = await getSPFLookupTree('ex.com');
        const child = tree.children.find(c => c.target === 'roto.com');
        expect(child.tree.error).toBe('no_spf_record');
    });

    it('no marca no_spf_record en el ápex (el dominio simplemente no tiene SPF)', async () => {
        global.fetch = spfMock({});
        const tree = await getSPFLookupTree('sin-spf.com');
        expect(tree.error).toBeNull();
        expect(tree.record).toBeNull();
    });

    it('marca void los mecanismos a/mx/exists cuya consulta vuelve vacía o NXDOMAIN', async () => {
        global.fetch = spfMockWithHosts(
            { 'ex.com': 'v=spf1 a:vivo.com a:muerto.com mx:sinmx.com exists:no.com -all' },
            {
                'vivo.com': { A: [{ type: 1, data: '1.2.3.4' }] },
                'muerto.com': { A: 'nxdomain', AAAA: 'nxdomain' },
                'sinmx.com': { MX: null },
                'no.com': { A: 'nxdomain' }
            }
        );
        const tree = await getSPFLookupTree('ex.com');
        const voidOf = (target) => tree.children.find(c => c.target === target).void;
        expect(voidOf('vivo.com')).toBe(false);
        expect(voidOf('muerto.com')).toBe(true);
        expect(voidOf('sinmx.com')).toBe(true);
        expect(voidOf('no.com')).toBe(true);
    });

    it('un host con solo AAAA no cuenta como void', async () => {
        global.fetch = spfMockWithHosts(
            { 'ex.com': 'v=spf1 a:solo-v6.com -all' },
            { 'solo-v6.com': { A: null, AAAA: [{ type: 28, data: '::1' }] } }
        );
        const tree = await getSPFLookupTree('ex.com');
        expect(tree.children.find(c => c.target === 'solo-v6.com').void).toBe(false);
    });

    it('cuenta los mecanismos con máscara CIDR (a/24, mx/24)', async () => {
        global.fetch = spfMock({ 'ex.com': 'v=spf1 a/24 mx/24 -all' });
        const tree = await getSPFLookupTree('ex.com');
        expect(tree.lookups).toBe(2);
    });

    it('un include repetido entre ramas hermanas no es un bucle', async () => {
        global.fetch = spfMock({
            'root.com': 'v=spf1 include:a.com include:b.com -all',
            'a.com': 'v=spf1 include:shared.com -all',
            'b.com': 'v=spf1 include:shared.com -all',
            'shared.com': 'v=spf1 ip4:1.2.3.4 -all'
        });
        const tree = await getSPFLookupTree('root.com');
        // 2 includes directos + 1 include dentro de cada rama = 4; ninguna marca 'loop'.
        expect(tree.lookups).toBe(4);
        const flatErrors = JSON.stringify(tree).match(/"error":"loop"/g);
        expect(flatErrors).toBeNull();
    });

    it('detecta un bucle real (a→b→a)', async () => {
        global.fetch = spfMock({
            'a.com': 'v=spf1 include:b.com -all',
            'b.com': 'v=spf1 include:a.com -all'
        });
        const tree = await getSPFLookupTree('a.com');
        expect(JSON.stringify(tree)).toContain('"error":"loop"');
    });
});

describe('getSPFLookupTree: presupuesto de sondas void', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('con 30 mecanismos a/mx sondea como mucho 20, aunque includes y sondas vayan a la vez', async () => {
        // 15 mecanismos en el ápex y 15 en un include: las sondas del ápex y la bajada al
        // include ya no van una detrás de otra, y el tope tiene que seguir siendo global.
        const mech = (pre) => Array.from({ length: 15 }, (_, i) => `a:${pre}${i}.otra.example`).join(' ');
        global.fetch = fetchMock((name, type) => {
            if (type === 'TXT' && name === 'p.example') return { Status: 0, Answer: [{ type: 16, data: `"v=spf1 ${mech('x')} include:hijo.example -all"` }] };
            if (type === 'TXT' && name === 'hijo.example') return { Status: 0, Answer: [{ type: 16, data: `"v=spf1 ${mech('y')} -all"` }] };
            return { Status: 0 };
        });
        const tree = await getSPFLookupTree('p.example');
        const probed = (node) => node.children.reduce((n, c) => n + ('void' in c ? 1 : 0) + (c.tree ? probed(c.tree) : 0), 0);
        expect(probed(tree)).toBe(20);
        // El padre reparte antes que sus hijos: sus 15 sondas van todas.
        expect(tree.children.filter(c => 'void' in c)).toHaveLength(15);
    });
});

describe('getDKIM (TXT multi-string)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('concatena una clave DKIM partida en varios chunks entrecomillados', async () => {
        global.fetch = fetchMock((name) =>
            name === 'default._domainkey.ex.com'
                ? { Status: 0, Answer: [{ type: 16, data: '"v=DKIM1; k=rsa; p=AAAA" "BBBBCCCC"' }] }
                : { Status: 0 }
        );
        const r = await getDKIM('ex.com', 'default');
        expect(r.records).toHaveLength(1);
        expect(r.records[0].record).toBe('v=DKIM1; k=rsa; p=AAAABBBBCCCC');
    });

    it('marca la CAUSA de cada selector sin comprobar y cuántos se intentaron', async () => {
        // "No se pudo comprobar" no es lo mismo que "no hay DKIM ahí", y un SERVFAIL de la
        // zona auditada no es lo mismo que quedarse sin red: la UI dice cosas distintas.
        global.fetch = fetchMock(() => ({ Status: 2 }));
        const r = await getDKIM('rota.example', ['s1', 's2']);
        expect(r.attempted).toBe(2);
        expect(r.records).toHaveLength(0);
        expect(r.errors.map(e => e.selector).sort()).toEqual(['s1', 's2']);
        expect(r.errors.every(e => e.code === 'servfail')).toBe(true);
    });
});

describe('getMX (Null MX y robustez)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('reconoce Null MX (RFC 7505, "0 .") como array vacío marcado', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 15, data: '0 .' }] }));
        const mx = await getMX('parked.example');
        expect(mx).toHaveLength(0);
        expect(mx.nullMx).toBe(true);
    });

    it('ordena por prioridad y quita el punto final del host', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [
            { type: 15, data: '20 mx2.example.com.' },
            { type: 15, data: '10 mx1.example.com.' }
        ] }));
        const mx = await getMX('example.com');
        expect(mx.map(r => r.host)).toEqual(['mx1.example.com', 'mx2.example.com']);
        expect(mx.nullMx).toBeUndefined();
    });

    it('descarta registros MX malformados sin lanzar', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [
            { type: 15, data: '10' },
            { type: 15, data: '5 mx.example.com.' }
        ] }));
        const mx = await getMX('example.com');
        expect(mx).toHaveLength(1);
        expect(mx[0].host).toBe('mx.example.com');
    });
});

describe('getDMARC (herencia del dominio organizativo)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('devuelve el registro del subdominio cuando existe', async () => {
        global.fetch = fetchMock((name) =>
            name === '_dmarc.mail.example.com'
                ? { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject"' }] }
                : { Status: 0 }
        );
        const r = await getDMARC('mail.example.com');
        expect(r.record).toContain('p=reject');
    });
});

describe('checkRBL', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('listed con código 127.0.0.2', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 1, data: '127.0.0.2' }] }));
        const r = await checkRBL('1.2.3.4', 'bl.example');
        expect(r.status).toBe('listed');
        expect(r.listed).toBe(true);
    });

    it('error/inconcluso con 127.255.255.254 (resolver público bloqueado)', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 1, data: '127.255.255.254' }] }));
        const r = await checkRBL('1.2.3.4', 'bl.example');
        expect(r.status).toBe('error');
        expect(r.listed).toBe(false);
    });

    it('clean cuando no hay respuesta (NXDOMAIN)', async () => {
        global.fetch = fetchMock(() => ({ Status: 3 }));
        const r = await checkRBL('1.2.3.4', 'bl.example');
        expect(r.status).toBe('clean');
        expect(r.listed).toBe(false);
    });
});

describe('checkDomainExists', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('false en NXDOMAIN (Status 3)', async () => {
        global.fetch = fetchMock(() => ({ Status: 3 }));
        expect(await checkDomainExists('nope.example')).toBe(false);
    });

    it('true cuando el dominio existe (Status 0)', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 2, data: 'ns1.example.com.' }] }));
        expect(await checkDomainExists('exists.example')).toBe(true);
    });
});

describe('getDNSSEC', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('signed cuando hay DNSKEY (type 48) y flag AD', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, AD: true, Answer: [{ type: 48, data: '256 3 8 AwEAAd...' }] }));
        const r = await getDNSSEC('signed.example');
        expect(r.signed).toBe(true);
        expect(r.ad).toBe(true);
    });

    it('no firmado sin DNSKEY', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, AD: false }));
        const r = await getDNSSEC('plain.example');
        expect(r.signed).toBe(false);
    });
});

describe('checkDMARCExternalAuth', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('authorized=true cuando el destino publica _report._dmarc', async () => {
        global.fetch = fetchMock((name) =>
            name === 'acme.com._report._dmarc.ext.com'
                ? { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1"' }] }
                : { Status: 0 }
        );
        const r = await checkDMARCExternalAuth('acme.com', ['mailto:rua@ext.com']);
        expect(r).toHaveLength(1);
        expect(r[0].destDomain).toBe('ext.com');
        expect(r[0].authorized).toBe(true);
    });

    it('authorized=false cuando el destino externo no autoriza', async () => {
        global.fetch = fetchMock(() => ({ Status: 0 }));
        const r = await checkDMARCExternalAuth('acme.com', ['mailto:rua@ext.com']);
        expect(r[0].authorized).toBe(false);
    });

    it('ignora destinos del mismo dominio', async () => {
        global.fetch = fetchMock(() => ({ Status: 0 }));
        const r = await checkDMARCExternalAuth('acme.com', ['mailto:rua@acme.com']);
        expect(r).toHaveLength(0);
    });

    it('comprueba varios destinos a la vez y conserva el orden de los URIs', async () => {
        // El primer destino tarda más: si el resultado siguiera el orden de llegada, el
        // panel pintaría los destinos desordenados respecto al registro.
        global.fetch = vi.fn(async (url) => {
            const name = new URL(String(url)).searchParams.get('name');
            if (name === 'acme.com._report._dmarc.lento.com') await new Promise(r => setTimeout(r, 20));
            const ok = name === 'acme.com._report._dmarc.rapido.com';
            return { ok: true, status: 200, json: async () => (ok ? { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1"' }] } : { Status: 0 }) };
        });
        const r = await checkDMARCExternalAuth('acme.com', ['mailto:a@lento.com', 'mailto:b@rapido.com', 'mailto:c@lento.com']);
        expect(r.map(x => [x.destDomain, x.authorized])).toEqual([['lento.com', false], ['rapido.com', true]]);
    });
});

describe('fetchMTASTSPolicyFile: validación del dominio en el punto del fetch', () => {
    afterEach(() => vi.restoreAllMocks());

    it('rechaza un dominio con formato inválido sin llegar a hacer la petición', async () => {
        global.fetch = vi.fn();
        const r = await fetchMTASTSPolicyFile('no es un dominio/../etc');
        expect(r.validationReason).toBe('invalid_domain');
        expect(r.valid).toBe(false);
        expect(global.fetch).not.toHaveBeenCalled();
    });
});

describe('checkDMARCExternalAuth: la comparación es por dominio ORGANIZATIVO (RFC 7489 §7.1)', () => {
    // Sin limpiar la caché, la respuesta del test anterior para el mismo nombre se
    // reutiliza y el siguiente caso mide lo que no es.
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    // El RFC exige verificación solo cuando difiere el dominio organizativo. Comparar
    // cadenas exactas acusaba de "destino externo no autorizado" a quien manda los
    // informes a un subdominio propio, que es la práctica habitual (amazon.com →
    // dmarc.amazon.com): un error rojo sobre una configuración correcta.
    const noDebeConsultar = async (domain, uris) => {
        const fetchSpy = vi.fn();
        global.fetch = fetchSpy;
        const r = await checkDMARCExternalAuth(domain, uris);
        expect(r).toEqual([]);
        expect(fetchSpy).not.toHaveBeenCalled();
    };

    it('un subdominio propio no requiere autorización', async () => {
        await noDebeConsultar('amazon.com', ['mailto:report@dmarc.amazon.com']);
    });

    it('tampoco al analizar un subdominio cuyo destino cuelga del dominio raíz', async () => {
        await noDebeConsultar('news.acme.com', ['mailto:r@dmarc.acme.com']);
    });

    it('funciona con TLD compuestos', async () => {
        await noDebeConsultar('acme.co.uk', ['mailto:r@dmarc.acme.co.uk']);
    });

    it('un destino realmente externo SÍ se verifica y se marca si falta el registro', async () => {
        global.fetch = vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ Status: 3 }) }));
        const r = await checkDMARCExternalAuth('acme.com', ['mailto:r@rua.proveedor.com']);
        expect(r).toEqual([{ uri: 'mailto:r@rua.proveedor.com', destDomain: 'rua.proveedor.com', authorized: false }]);
        expect(global.fetch).toHaveBeenCalled();
    });

    it('y se marca autorizado si el destino publica el registro', async () => {
        global.fetch = vi.fn(async () => ({
            ok: true, status: 200,
            json: async () => ({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1"' }] })
        }));
        const r = await checkDMARCExternalAuth('acme.com', ['mailto:r@rua.proveedor.com']);
        expect(r[0].authorized).toBe(true);
    });
});

// ===========================================================================
// Sondas del hospedaje del correo
// Las respuestas de Team Cymru son TRANSCRIPCIONES literales de consultas reales:
// si el formato del TXT cambia, el parser debe romperse aquí y no en producción.
// ===========================================================================

describe('reverseIpForDns', () => {
    it('invierte IPv4 por octetos', () => {
        expect(reverseIpForDns('192.0.2.26')).toBe('26.2.0.192');
    });

    it('expande e invierte IPv6 por nibbles, incluida la abreviatura ::', () => {
        expect(reverseIpForDns('2001:db8::1')).toBe(
            '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2'
        );
    });

    it('devuelve null ante entradas que no son una IP', () => {
        expect(reverseIpForDns('no-soy-una-ip')).toBeNull();
        expect(reverseIpForDns('1.2.3')).toBeNull();
        expect(reverseIpForDns('999.1.1.1')).toBeNull();
        expect(reverseIpForDns('')).toBeNull();
        expect(reverseIpForDns(null)).toBeNull();
    });
});

describe('getAutodiscover', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('conserva el CNAME de la cadena además de la IP final', async () => {
        global.fetch = fetchMock((name) => {
            if (name === 'autodiscover.acme.com') {
                return { Status: 0, Answer: [
                    { type: 5, data: 'autodiscover.outlook.com.' },
                    { type: 1, data: '52.98.1.1' }
                ] };
            }
            return { Status: 3, Answer: [] };
        });
        const r = await getAutodiscover('acme.com');
        expect(r.cname).toBe('autodiscover.outlook.com');
        expect(r.ips).toEqual(['52.98.1.1']);
        expect(r.status).toBe('ok');
    });

    it('distingue "no existe" de "no se pudo consultar"', async () => {
        // Esta distinción es la que impide leer un fallo de red como ausencia de
        // autodiscover, y de ahí como indicio de servidor propio.
        global.fetch = fetchMock(() => ({ Status: 3, Answer: [] }));
        expect((await getAutodiscover('acme.com')).status).toBe('nxdomain');

        clearDnsCache();
        global.fetch = fetchMock(() => ({ Status: 2, Answer: [] }));
        const r = await getAutodiscover('acme.com');
        expect(r.status).toBe('unavailable');
        expect(r.cname).toBeNull();
    });
});

describe('getIpIntel', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('parsea el ASN, el prefijo, el país y el nombre de la organización', async () => {
        global.fetch = fetchMock((name) => {
            if (name === '26.2.0.192.origin.asn.cymru.com') {
                return { Status: 0, Answer: [{ type: 16, data: '"64500 | 192.0.2.0/24 | ES | ripencc | 1996-12-02"' }] };
            }
            if (name === 'AS64500.asn.cymru.com') {
                return { Status: 0, Answer: [{ type: 16, data: '"64500 | ES | ripencc | 2018-01-16 | AS_GRUPOMODA - GRUPO MODA SOCIEDAD ANONIMA, ES"' }] };
            }
            if (name === '26.2.0.192.in-addr.arpa') {
                return { Status: 0, Answer: [{ type: 12, data: '26.customer.static.isp.example.' }] };
            }
            return { Status: 3, Answer: [] };
        });
        const r = await getIpIntel('192.0.2.26');
        expect(r.asn).toBe('64500');
        expect(r.prefix).toBe('192.0.2.0/24');
        expect(r.cc).toBe('ES');
        expect(r.asName).toBe('AS_GRUPOMODA - GRUPO MODA SOCIEDAD ANONIMA, ES');
        expect(r.ptr).toBe('26.customer.static.isp.example');
    });

    it('degrada a null cuando Cymru no responde, sin inventar nada', async () => {
        global.fetch = fetchMock(() => ({ Status: 3, Answer: [] }));
        const r = await getIpIntel('198.51.100.1');
        expect(r.asn).toBeNull();
        expect(r.asName).toBeNull();
        expect(r.ptr).toBeNull();
    });

    it('no consulta nada si la IP no es válida', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [] }));
        const r = await getIpIntel('no-es-ip');
        expect(global.fetch).not.toHaveBeenCalled();
        expect(r.asn).toBeNull();
    });

    it('usa la zona IPv6 de Cymru para direcciones IPv6', async () => {
        const seen = [];
        global.fetch = fetchMock((name) => { seen.push(name); return { Status: 3, Answer: [] }; });
        await getIpIntel('2001:db8::1');
        expect(seen.some(n => n.endsWith('.origin6.asn.cymru.com'))).toBe(true);
        expect(seen.some(n => n.endsWith('.ip6.arpa'))).toBe(true);
    });
});

describe('getDkimSelectorChain', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('conserva el CNAME al tenant, que es lo que getDKIM descarta', async () => {
        global.fetch = fetchMock((name) => {
            if (name === 'selector1._domainkey.acme.com') {
                return { Status: 0, Answer: [
                    { type: 5, data: 'selector1-acme-com._domainkey.acmetenant.onmicrosoft.com.' },
                    { type: 16, data: '"v=DKIM1; k=rsa; p=MIIB"' }
                ] };
            }
            return { Status: 3, Answer: [] };
        });
        const r = await getDkimSelectorChain('acme.com', ['selector1', 'selector2']);
        expect(r).toHaveLength(2);
        expect(r[0].cname).toBe('selector1-acme-com._domainkey.acmetenant.onmicrosoft.com');
        expect(r[0].hasKey).toBe(true);
        expect(r[1].cname).toBeNull();
    });

    it('reutiliza la caché de la consulta que ya hizo getDKIM', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 16, data: '"v=DKIM1; p=abc"' }] }));
        await queryDNS('selector1._domainkey.acme.com', 'TXT');
        const antes = global.fetch.mock.calls.length;
        await getDkimSelectorChain('acme.com', ['selector1']);
        expect(global.fetch.mock.calls.length).toBe(antes);
    });
});

// ===========================================================================
// RFC 9989 / 9990: Tree Walk, verificación de destinos externos y reconocimiento
// ===========================================================================

// Zona simulada: nombre → lista de TXT. Lo que no está responde NXDOMAIN.
function txtZone(zone) {
    return fetchMock((name, type) => {
        if (type === 'TXT' && zone[name]) {
            return { Status: 0, Answer: zone[name].map(v => ({ type: 16, data: `"${v}"` })) };
        }
        return { Status: 3 };
    });
}

describe('isDmarcRecord (RFC 9989 §4.7/§4.8)', () => {
    it('admite espacios alrededor del "=" y exige DMARC1 exacto', () => {
        expect(isDmarcRecord('v=DMARC1; p=reject')).toBe(true);
        expect(isDmarcRecord('v = DMARC1; p=reject')).toBe(true);
        expect(isDmarcRecord('v=DMARC1')).toBe(true);
        expect(isDmarcRecord('v=DMARC10; p=reject')).toBe(false);
        expect(isDmarcRecord('v=dmarc1; p=reject')).toBe(false);
        expect(isDmarcRecord('p=reject; v=DMARC1')).toBe(false);
    });
});

describe('discoverDmarcPolicy (DNS Tree Walk)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('usa el registro propio y aun así determina el dominio organizativo', async () => {
        global.fetch = txtZone({ '_dmarc.example.com': ['v=DMARC1; p=reject'] });
        const r = await discoverDmarcPolicy('example.com');
        expect(r).toMatchObject({ source: 'author', policyDomain: 'example.com', orgDomain: 'example.com', inherited: false });
        expect(r.walked.map(w => w.name)).toEqual(['example.com', 'com']);
    });

    it('un subdominio sin registro hereda el del dominio organizativo', async () => {
        global.fetch = txtZone({ '_dmarc.example.com': ['v=DMARC1; p=reject; sp=quarantine'] });
        const r = await discoverDmarcPolicy('shop.example.com');
        expect(r).toMatchObject({ source: 'org', policyDomain: 'example.com', orgDomain: 'example.com', inherited: true, inheritedFrom: 'example.com' });
        expect(r.record).toContain('sp=quarantine');
    });

    it('funciona con marcas cortas bajo un ccTLD (la heurística no lo hacía)', async () => {
        global.fetch = txtZone({ '_dmarc.abc.es': ['v=DMARC1; p=reject'] });
        const r = await discoverDmarcPolicy('correo.abc.es');
        expect(r).toMatchObject({ source: 'org', policyDomain: 'abc.es', orgDomain: 'abc.es' });
    });

    it('psd=n en un nivel intermedio lo declara organizativo y detiene la búsqueda', async () => {
        global.fetch = txtZone({
            '_dmarc.dept.example.com': ['v=DMARC1; p=quarantine; psd=n'],
            '_dmarc.example.com': ['v=DMARC1; p=reject']
        });
        const r = await discoverDmarcPolicy('a.dept.example.com');
        expect(r).toMatchObject({ source: 'org', orgDomain: 'dept.example.com', policyDomain: 'dept.example.com' });
    });

    it('varios registros en el propio dominio se descartan y se sube a buscar', async () => {
        global.fetch = txtZone({
            '_dmarc.shop.example.com': ['v=DMARC1; p=none', 'v=DMARC1; p=reject'],
            '_dmarc.example.com': ['v=DMARC1; p=quarantine']
        });
        const r = await discoverDmarcPolicy('shop.example.com');
        expect(r.multiple).toBe(true);
        expect(r.records).toHaveLength(2);
        expect(r).toMatchObject({ source: 'org', policyDomain: 'example.com' });
    });

    it('en el dominio organizativo, varios registros significan no tener política', async () => {
        global.fetch = txtZone({ '_dmarc.example.com': ['v=DMARC1; p=none', 'v=DMARC1; p=reject'] });
        const r = await discoverDmarcPolicy('example.com');
        expect(r).toMatchObject({ multiple: true, record: null, source: null });
    });

    it('un ancestro que no responde deja la búsqueda incompleta, no "sin registro"', async () => {
        global.fetch = fetchMock((name) => {
            if (name === '_dmarc.com') return { Status: 2 };
            if (name === '_dmarc.example.com') return { Status: 3 };
            return { Status: 3 };
        });
        const r = await discoverDmarcPolicy('example.com');
        expect(r.incomplete).toBe(true);
        expect(r.walked.find(w => w.name === 'com').status).toBe('error');
    });

    it('un SERVFAIL en el propio dominio se propaga (DMARC "no disponible")', async () => {
        global.fetch = fetchMock(() => ({ Status: 2 }));
        await expect(discoverDmarcPolicy('rota.example')).rejects.toMatchObject({ code: 'servfail' });
    });
});

describe('checkDMARCExternalAuth (RFC 9990 §4)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('antepone el dominio DONDE se encontró la política, no el subdominio auditado', async () => {
        const asked = [];
        global.fetch = fetchMock((name) => {
            asked.push(name);
            return name === 'example.com._report._dmarc.rua.vendor.net'
                ? { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1"' }] }
                : { Status: 3 };
        });
        const r = await checkDMARCExternalAuth('example.com', ['mailto:x@rua.vendor.net'], { orgDomain: 'example.com' });
        expect(r[0].authorized).toBe(true);
        expect(asked).toContain('example.com._report._dmarc.rua.vendor.net');
    });

    it('un destino bajo el dominio organizativo no se verifica, aunque la marca sea corta', async () => {
        const fetchSpy = vi.fn();
        global.fetch = fetchSpy;
        const r = await checkDMARCExternalAuth('abc.es', ['mailto:d@reports.abc.es'], { orgDomain: 'abc.es' });
        expect(r).toEqual([]);
        expect(fetchSpy).not.toHaveBeenCalled();
    });

    it('con psd=n, un destino en el dominio padre SÍ es externo', async () => {
        global.fetch = fetchMock(() => ({ Status: 3 }));
        const r = await checkDMARCExternalAuth('dept.example.com', ['mailto:d@example.com'], { orgDomain: 'dept.example.com' });
        expect(r[0]).toMatchObject({ destDomain: 'example.com', authorized: false });
    });

    it('el registro de autorización exige v=DMARC1 al principio y respeta mayúsculas', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 16, data: '"v=dmarc1"' }] }));
        const r = await checkDMARCExternalAuth('example.com', ['mailto:x@ext.net'], { orgDomain: 'example.com' });
        expect(r[0].authorized).toBe(false);
    });

    it('expone el rua con el que el receptor reescribe el destino', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; rua=mailto:otro@ext.net"' }] }));
        const r = await checkDMARCExternalAuth('example.com', ['mailto:x@ext.net'], { orgDomain: 'example.com' });
        expect(r[0]).toMatchObject({ authorized: true, override: 'mailto:otro@ext.net' });
    });
});

describe('DKIM: v= es opcional (RFC 6376 §3.6.1)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('isDkimKeyRecord', () => {
        expect(isDkimKeyRecord('v=DKIM1; k=rsa; p=AAAA')).toBe(true);
        expect(isDkimKeyRecord('k=rsa; p=AAAA')).toBe(true);
        expect(isDkimKeyRecord('p=')).toBe(true);
        expect(isDkimKeyRecord('v=DKIM2; p=AAAA')).toBe(false);
        expect(isDkimKeyRecord('google-site-verification=abc')).toBe(false);
    });

    it('getDKIM encuentra una clave publicada sin v=DKIM1', async () => {
        global.fetch = fetchMock((name) =>
            name === 's1._domainkey.ex.com'
                ? { Status: 0, Answer: [{ type: 16, data: '"k=rsa; p=AAAABBBB"' }] }
                : { Status: 3 }
        );
        const r = await getDKIM('ex.com', 's1');
        expect(r.records).toHaveLength(1);
    });
});

describe('MTA-STS sin contactar con el dominio auditado', () => {
    beforeEach(() => { clearDnsCache(); resetSettingsCache(); saveSettings({ ...DEFAULT_SETTINGS }); });
    afterEach(() => { vi.restoreAllMocks(); saveSettings({ ...DEFAULT_SETTINGS }); resetSettingsCache(); });

    const dohAndPolicy = (hostExists) => vi.fn(async (url) => {
        const href = String(url);
        if (href.includes('mta-sts.acme.com/.well-known')) {
            return { ok: true, status: 200, type: 'basic', text: async () => 'version: STSv1\nmode: enforce\nmx: mx.acme.com\nmax_age: 604800\n' };
        }
        const u = new URL(href);
        const name = u.searchParams.get('name');
        const type = u.searchParams.get('type');
        let body = { Status: 3 };
        if (name === '_mta-sts.acme.com' && type === 'TXT') body = { Status: 0, Answer: [{ type: 16, data: '"v=STSv1; id=1"' }] };
        if (hostExists && name === 'mta-sts.acme.com' && type === 'A') body = { Status: 0, Answer: [{ type: 1, data: '192.0.2.10' }] };
        return { ok: true, status: 200, json: async () => body };
    });

    it('por defecto no descarga la política: ni una petición a mta-sts.<dominio>', async () => {
        global.fetch = dohAndPolicy(true);
        const r = await getMTASTS('acme.com');
        expect(r.policy.validationReason).toBe('not_fetched');
        expect(global.fetch.mock.calls.some(([u]) => String(u).includes('mta-sts.acme.com/.well-known'))).toBe(false);
    });

    it('si mta-sts.<dominio> no resuelve, la política está rota (solo DNS)', async () => {
        global.fetch = dohAndPolicy(false);
        const r = await getMTASTS('acme.com');
        expect(r.policy).toMatchObject({ validationReason: 'host_missing', host: 'mta-sts.acme.com' });
    });

    it('con el ajuste activado, la descarga directa se hace y sin Referer', async () => {
        saveSettings({ contactAuditedHosts: true });
        global.fetch = dohAndPolicy(true);
        const r = await getMTASTS('acme.com');
        expect(r.policy.valid).toBe(true);
        const call = global.fetch.mock.calls.find(([u]) => String(u).includes('mta-sts.acme.com/.well-known'));
        expect(call[1].referrerPolicy).toBe('no-referrer');
    });
});

describe('DNSSEC y DANE: validación', () => {
    beforeEach(() => { clearDnsCache(); resetSettingsCache(); saveSettings({ ...DEFAULT_SETTINGS }); });
    afterEach(() => { vi.restoreAllMocks(); saveSettings({ ...DEFAULT_SETTINGS }); resetSettingsCache(); });

    it('getDNSSEC distingue DNSKEY sin validar y sabe si el resolver valida', async () => {
        global.fetch = fetchMock(() => ({ Status: 0, AD: false, Answer: [{ type: 48, data: '257 3 13 abc' }] }));
        const r = await getDNSSEC('island.example');
        expect(r).toMatchObject({ signed: true, hasDnskey: true, ad: false, validationKnown: true });
    });

    it('getDANE anota si cada TLSA llegó validado, sin alterar la lista de hosts', async () => {
        global.fetch = fetchMock((name) => name === '_25._tcp.mx.acme.com'
            ? { Status: 0, AD: true, Answer: [{ type: 52, data: '3 1 1 abc' }] }
            : { Status: 3 });
        const r = await getDANE(['mx.acme.com']);
        expect(Object.keys(r)).toEqual(['mx.acme.com']);
        expect(r.validated['mx.acme.com']).toBe(true);
    });
});

describe('getSPFLookupTree: redirect= se ignora si hay all (RFC 7208 §6.1)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('no sigue ni cuenta el redirect cuando el registro ya tiene all', async () => {
        global.fetch = txtZone({
            'ex.com': ['v=spf1 ip4:192.0.2.1 redirect=_spf.otro.com -all'],
            '_spf.otro.com': ['v=spf1 include:a.com include:b.com -all']
        });
        const tree = await getSPFLookupTree('ex.com');
        expect(tree.lookups).toBe(0);
        expect(tree.children.some(c => c.type === 'redirect')).toBe(false);
    });
});

describe('checkLookalikes', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    const baseline = { domain: 'acme.es', mx: ['mx1.acme.es'], ns: ['ns1.acme.es', 'ns2.acme.es'] };
    const candidates = [
        { domain: 'acme.com', technique: 'tld' },
        { domain: 'acme-es.com', technique: 'combo' },
        { domain: 'acrne.es', technique: 'homoglyph' },
        { domain: 'acm.es', technique: 'omission' },
        { domain: 'amce.es', technique: 'transposition' }
    ];

    it('separa libres, ajenos con MX, registrados sin MX, propios y sin resolver', async () => {
        global.fetch = fetchMock((name, type) => {
            if (name === 'acme.com' && type === 'MX') return { Status: 0, Answer: [{ type: 15, data: '10 mx1.acme.es.' }] };
            if (name === 'acme-es.com' && type === 'MX') return { Status: 0, Answer: [{ type: 15, data: '10 mail.evil.example.' }] };
            if (name === 'acrne.es' && type === 'MX') return { Status: 0 };
            if (name === 'acm.es' && type === 'MX') return { Status: 3 };
            if (name === 'amce.es' && type === 'MX') return { Status: 2 };
            if (type === 'NS') return { Status: 0, Answer: [{ type: 2, data: 'ns1.parking.example.' }] };
            return { Status: 0 };
        });
        const r = await checkLookalikes(candidates, baseline);
        expect(r.checked).toBe(5);
        expect(r.unresolved).toBe(1);
        // Orden: primero los ajenos con MX, luego los registrados, y los propios al final.
        expect(r.found.map(f => [f.domain, f.kind])).toEqual([
            ['acme-es.com', 'mx'],
            ['acrne.es', 'registered'],
            ['acme.com', 'own']
        ]);
        expect(r.found[0]).toMatchObject({ technique: 'combo', mx: ['mail.evil.example'], ns: ['ns1.parking.example'] });
        expect(r.found[0]).not.toHaveProperty('index');
    });

    it('guarda el SPF de los que reciben correo: null si no publica, undefined si falló', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'MX') return { Status: 0, Answer: [{ type: 15, data: '10 mail.evil.example.' }] };
            if (name === 'acme.net' && type === 'TXT') return { Status: 0, Answer: [{ type: 16, data: '"google-site-verification=x"' }, { type: 16, data: '"v=spf1 include:_spf.google.com ~all"' }] };
            if (name === 'acme.org' && type === 'TXT') return { Status: 2 };
            return { Status: 0 };
        });
        const r = await checkLookalikes(['acme.net', 'acme.info', 'acme.org'].map(domain => ({ domain, technique: 'tld' })), baseline);
        const spf = Object.fromEntries(r.found.map(f => [f.domain, f.spf]));
        expect(spf['acme.net']).toBe('v=spf1 include:_spf.google.com ~all');
        expect(spf['acme.info']).toBeNull();
        expect(spf['acme.org']).toBeUndefined();
        expect(r.found.find(f => f.domain === 'acme.org')).toHaveProperty('spf', undefined);
    });

    it('un Null MX cuenta como registrado sin MX', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'MX') return { Status: 0, Answer: [{ type: 15, data: '0 .' }] };
            return { Status: 0 };
        });
        const r = await checkLookalikes([{ domain: 'acme.net', technique: 'tld' }], baseline);
        expect(r.found).toEqual([expect.objectContaining({ domain: 'acme.net', kind: 'registered', mx: [] })]);
    });
});


describe('getEntraTenant (descubrimiento OIDC de Microsoft)', () => {
    afterEach(() => vi.restoreAllMocks());
    const json = (status, body) => vi.fn(async () => ({ ok: status < 400, status, json: async () => body }));

    it('saca el tenant y la región del documento OIDC', async () => {
        global.fetch = json(200, {
            issuer: 'https://login.microsoftonline.com/9744600E-3e04-492e-baa1-25ec245c6f10/v2.0',
            tenant_region_scope: 'EU',
            cloud_instance_name: 'microsoftonline.com'
        });
        await expect(getEntraTenant('acme.com')).resolves.toEqual({ status: 'found', id: '9744600e-3e04-492e-baa1-25ec245c6f10', region: 'EU', cloud: 'microsoftonline.com' });
        const [url, init] = global.fetch.mock.calls[0];
        expect(url).toBe('https://login.microsoftonline.com/acme.com/v2.0/.well-known/openid-configuration');
        expect(init).toMatchObject({ credentials: 'omit', referrerPolicy: 'no-referrer' });
    });

    it('el tenant de cuentas personales (el que sale para gmail.com) no cuenta', async () => {
        global.fetch = json(200, { issuer: 'https://login.microsoftonline.com/9cd80435-793b-4f48-844b-6b3f37d1c1f3/v2.0' });
        await expect(getEntraTenant('gmail.com')).resolves.toEqual({ status: 'none' });
    });

    it('AADSTS90002 es "sin tenant"; otro error o un fallo de red, "no disponible"', async () => {
        global.fetch = json(400, { error: 'invalid_tenant', error_codes: [90002] });
        await expect(getEntraTenant('nadie.example')).resolves.toEqual({ status: 'none' });
        global.fetch = json(500, {});
        await expect(getEntraTenant('acme.com')).resolves.toEqual({ status: 'unavailable' });
        global.fetch = vi.fn(async () => { throw new TypeError('offline'); });
        await expect(getEntraTenant('acme.com')).resolves.toEqual({ status: 'unavailable' });
        global.fetch = json(200, { issuer: 'sin guid' });
        await expect(getEntraTenant('acme.com')).resolves.toEqual({ status: 'unavailable' });
    });

    it('un dominio no válido no sale a la red; cancelado, rechaza', async () => {
        global.fetch = vi.fn();
        await expect(getEntraTenant('no válido')).resolves.toEqual({ status: 'none' });
        expect(global.fetch).not.toHaveBeenCalled();
        const ctrl = new AbortController();
        global.fetch = vi.fn(async (u, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('abort')))));
        const p = getEntraTenant('acme.com', { signal: ctrl.signal });
        ctrl.abort();
        await expect(p).rejects.toMatchObject({ code: 'aborted' });
    });
});

describe('checkMailSubdomains', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('devuelve solo los que envían o reciben, primero los suplantables, con la DMARC heredada', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'TXT' && name === 'news.acme.com') return { Status: 0, Answer: [{ type: 16, data: '"v=spf1 include:sendgrid.net -all"' }] };
            if (type === 'MX' && name === 'mail.acme.com') return { Status: 0, Answer: [{ type: 15, data: '10 mx.acme.com.' }] };
            if (type === 'TXT' && name === '_dmarc.mail.acme.com') return { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject"' }] };
            if (type === 'TXT' && name === '_dmarc.acme.com') return { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject; sp=none"' }] };
            if (type === 'TXT' && name === 'roto.acme.com') return { Status: 2 };
            if (type === 'MX' && name === 'roto.acme.com') return { Status: 2 };
            return { Status: 0 };
        });
        const r = await checkMailSubdomains(['mail.acme.com', 'news.acme.com', 'web.acme.com', 'roto.acme.com']);
        expect(r.checked).toBe(4);
        expect(r.unresolved).toBe(1);
        expect(r.found.map(f => [f.name, f.policy, f.spoofable])).toEqual([
            ['news.acme.com', 'none', true],
            ['mail.acme.com', 'reject', false]
        ]);
        expect(r.found[0].inherited).toBe(true);
    });

    it('cancelado, rechaza', async () => {
        global.fetch = fetchMock(() => ({ Status: 0 }));
        const ctrl = new AbortController();
        ctrl.abort();
        await expect(checkMailSubdomains(['a.acme.com'], { signal: ctrl.signal })).rejects.toMatchObject({ code: 'aborted' });
    });

    it('detecta un CNAME colgante apuntando a NXDOMAIN como takeover aunque no tenga SPF ni MX', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'CNAME' && name === 'shop.acme.com') {
                return { Status: 0, Answer: [{ type: 5, data: 'acme-old.myshopify.com.' }] };
            }
            if (type === 'A' && name === 'acme-old.myshopify.com') {
                return { Status: 3 };
            }
            return { Status: 0 };
        });
        const r = await checkMailSubdomains(['shop.acme.com']);
        expect(r.found).toHaveLength(1);
        expect(r.found[0]).toMatchObject({
            name: 'shop.acme.com',
            cname: 'acme-old.myshopify.com',
            danglingCname: true,
            takeoverProvider: 'Shopify'
        });
    });

    it('no clasifica como subdominio con correo un CNAME activo que hereda el SPF o MX del SaaS destino', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'CNAME' && name === 'shop.acme.com') {
                return { Status: 0, Answer: [{ type: 5, data: 'shops.myshopify.com.' }] };
            }
            if (type === 'TXT' && name === 'shop.acme.com') {
                return {
                    Status: 0,
                    Answer: [
                        { type: 5, data: 'shops.myshopify.com.' },
                        { type: 16, data: '"v=spf1 include:shops.shopify.com -all"' }
                    ]
                };
            }
            if (type === 'MX' && name === 'shop.acme.com') {
                return {
                    Status: 0,
                    Answer: [
                        { type: 5, data: 'shops.myshopify.com.' },
                        { type: 15, data: '10 mx.shopify.com.' }
                    ]
                };
            }
            if (type === 'A' && name === 'shops.myshopify.com') {
                return { Status: 0, Answer: [{ type: 1, data: '23.227.38.65' }] };
            }
            return { Status: 0 };
        });
        const r = await checkMailSubdomains(['shop.acme.com']);
        expect(r.checked).toBe(1);
        expect(r.found).toEqual([]);
    });
});

describe('macros SPF en el árbol, CNAME en getDKIM y getHostNetworkInfo', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('marca mecanismos con macros %{...} como macro=true sin consultar DNS ni contarlos como void', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'TXT' && name === 'macro.example') {
                return { Status: 0, Answer: [{ type: 16, data: '"v=spf1 exists:%{i}._spf.macro.example -all"' }] };
            }
            throw new Error(`No debería consultar macro literal: ${name}`);
        });
        const tree = await getSPFLookupTree('macro.example');
        expect(tree.children[0]).toMatchObject({ type: 'exists', macro: true });
        expect(tree.children[0].void).toBeUndefined();
    });

    it('conserva el destino CNAME en los selectores DKIM delegados', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'TXT' && name === 's1._domainkey.acme.com') {
                return {
                    Status: 0,
                    Answer: [
                        { type: 5, data: 's1.domainkey.u123.wl.sendgrid.net.' },
                        { type: 16, data: '"v=DKIM1; k=rsa; p=MIGfMA0G"' }
                    ]
                };
            }
            return { Status: 0 };
        });
        const res = await getDKIM('acme.com', 's1');
        expect(res.records[0].cname).toBe('s1.domainkey.u123.wl.sendgrid.net');
    });

    it('detecta CNAME en MX, MX sin IP e IPs privadas en getHostNetworkInfo', async () => {
        expect(isNonRoutableIp('10.0.0.5')).toBe(true);
        expect(isNonRoutableIp('192.168.1.1')).toBe(true);
        expect(isNonRoutableIp('93.184.216.34')).toBe(false);

        global.fetch = fetchMock((name, type) => {
            if (name === 'cname-mx.acme.com' && type === 'A') {
                return { Status: 0, Answer: [{ type: 5, data: 'target.acme.com.' }, { type: 1, data: '192.168.10.2' }] };
            }
            return { Status: 0 };
        });
        const info = await getHostNetworkInfo('cname-mx.acme.com');
        expect(info).toEqual({ ips: ['192.168.10.2'], cname: 'target.acme.com', unresolved: false, hasPrivateIp: true });

        const dead = await getHostNetworkInfo('dead-mx.acme.com');
        expect(dead.unresolved).toBe(true);
    });
});

describe('v5.8: precisión DNS/RFC (SPF case/chunks, AAAA autodiscover, múltiples MTA-STS/TLS-RPT, TTL y wildcard takeover)', () => {
    beforeEach(() => clearDnsCache());
    afterEach(() => vi.restoreAllMocks());

    it('getSPF acepta V=SPF1 insensible a mayúsculas, rechaza v=spf10, mide cada tramo y conserva TTL', async () => {
        const chunk1 = `V=SPF1 ${'ip4:198.51.100.1 '.repeat(10)}`;
        const chunk2 = `${'ip4:198.51.100.2 '.repeat(10)}-all`;
        global.fetch = fetchMock((name, type) => {
            if (type === 'TXT' && name === 'upper.example') {
                return {
                    Status: 0,
                    Answer: [
                        { type: 16, TTL: 300, data: '"v=spf10 -all"' },
                        { type: 16, TTL: 600, data: `"${chunk1}" "${chunk2}"` }
                    ]
                };
            }
            return { Status: 0 };
        });
        const spf = await getSPF('upper.example');
        expect(spf.multiple).toBe(false);
        expect(spf.record).toBe(chunk1 + chunk2);
        expect(spf.record.length).toBeGreaterThan(255);
        expect(spf.maxChunkBytes).toBeLessThanOrEqual(255);
        expect(spf.ttl).toBe(600);
    });

    it('getAutodiscover resuelve también AAAA en hosts IPv6-only', async () => {
        global.fetch = fetchMock((name, type) => {
            if (name === 'autodiscover.v6.example' && type === 'A') return { Status: 0 };
            if (name === 'autodiscover.v6.example' && type === 'AAAA') {
                return { Status: 0, Answer: [{ type: 28, data: '2001:db8::42' }] };
            }
            return { Status: 0 };
        });
        const r = await getAutodiscover('v6.example');
        expect(r).toEqual({ cname: null, ips: ['2001:db8::42'], status: 'ok' });
    });

    it('getMTASTS y getTLSRPT detectan múltiples registros TXT conflictivos y conservan TTL', async () => {
        global.fetch = fetchMock((name, type) => {
            if (name === '_mta-sts.dup.example' && type === 'TXT') {
                return {
                    Status: 0,
                    Answer: [
                        { type: 16, TTL: 300, data: '"v=STSv1; id=1"' },
                        { type: 16, TTL: 900, data: '"v=STSv1; id=2"' }
                    ]
                };
            }
            if (name === '_smtp._tls.dup.example' && type === 'TXT') {
                return {
                    Status: 0,
                    Answer: [
                        { type: 16, TTL: 1800, data: '"v=TLSRPTv1; rua=mailto:a@dup.example"' },
                        { type: 16, TTL: 1800, data: '"v=TLSRPTv1; rua=mailto:b@dup.example"' }
                    ]
                };
            }
            return { Status: 0 };
        });
        const sts = await getMTASTS('dup.example');
        expect(sts.multiple).toBe(true);
        expect(sts.records).toHaveLength(2);
        expect(sts.ttl).toBe(300);

        const tls = await getTLSRPT('dup.example');
        expect(tls.multiple).toBe(true);
        expect(tls.records).toHaveLength(2);
        expect(tls.ttl).toBe(1800);
    });

    it('checkMailSubdomains distingue delegación SaaS wildcard DNS (Status 0) de CNAME huérfano (NXDOMAIN)', async () => {
        global.fetch = fetchMock((name, type) => {
            if (type === 'CNAME' && name === 'docs.acme.com') {
                return { Status: 0, Answer: [{ type: 5, data: 'acme-docs.github.io.' }] };
            }
            if (type === 'A' && name === 'acme-docs.github.io') {
                return { Status: 0, Answer: [{ type: 1, data: '185.199.108.153' }] };
            }
            return { Status: 0 };
        });
        const r = await checkMailSubdomains(['docs.acme.com']);
        expect(r.found).toHaveLength(1);
        expect(r.found[0]).toMatchObject({
            name: 'docs.acme.com',
            danglingCname: false,
            takeoverProvider: 'GitHub Pages',
            takeoverState: 'wildcard_saas'
        });
    });
});
