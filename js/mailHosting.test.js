import { describe, it, expect } from 'vitest';
import { classifyMailHosting, asnMatchesBrand, hostingLevel } from './mailHosting.js';

// Los fixtures tienen la forma de medidas reales contra DNS en vivo (2026-09-17), con
// nombres, IPs y ASN ficticios: si el clasificador deja de reproducirlos, la regresión es
// real.

const operadora = {
    domain: 'operadora.example',
    mxIds: [{ host: 'mx01.hornetsecurity.com', type: 'seg', name: 'Hornetsecurity' }],
    autodiscover: { cname: 'autodiscover.outlook.com', ips: ['52.98.250.184'], status: 'ok' },
    ipIntel: { '52.98.250.184': { ip: '52.98.250.184', asn: '8075', asName: 'MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US', ptr: null } },
    dkimChains: [{ selector: 'selector1', cname: null, hasKey: false }],
    segFronting: true
};

const grupomoda = {
    domain: 'grupomoda.example',
    mxIds: [{ host: 'mxb-00000001.gslb.pphosted.com', type: 'seg', name: 'Proofpoint' }],
    autodiscover: { cname: null, ips: ['192.0.2.26'], status: 'ok' },
    ipIntel: {
        '192.0.2.26': {
            ip: '192.0.2.26', asn: '64500',
            asName: 'AS_GRUPOMODA - GRUPO MODA SOCIEDAD ANONIMA, ES',
            ptr: '26.customer.static.isp.example'
        }
    },
    dkimChains: [
        { selector: 'selector1', cname: 'selector1-grupomoda-example._domainkey.grupomodacorp.onmicrosoft.com', hasKey: true },
        { selector: 'selector2', cname: 'selector2-grupomoda-example._domainkey.grupomodacorp.onmicrosoft.com', hasKey: true }
    ],
    segFronting: true
};

const institucion = {
    domain: 'institucion.example',
    mxIds: [{ host: 'mxb-00000002.gslb.pphosted.com', type: 'seg', name: 'Proofpoint' }],
    autodiscover: { cname: 'correo.institucion.example', ips: ['192.0.2.104'], status: 'ok' },
    ipIntel: { '192.0.2.104': { ip: '192.0.2.104', asn: '8220', asName: 'COLT - COLT Technology Services Group Limited, GB', ptr: 'correo.institucion.example' } },
    dkimChains: [{ selector: 'selector1', cname: 'selector1-institucion-example._domainkey.institucioncorp.onmicrosoft.com', hasKey: true }],
    segFronting: true
};

const tiendas = {
    domain: 'tiendas.example',
    mxIds: [{ host: 'mx2.hc0000-00.c3s2.iphmx.com', type: 'seg', name: 'Cisco Email Security (IronPort)' }],
    autodiscover: { cname: null, ips: ['192.0.2.148'], status: 'ok' },
    ipIntel: { '192.0.2.148': { ip: '192.0.2.148', asn: '64501', asName: 'ASTIENDAS - Tiendas S.A, ES', ptr: null } },
    dkimChains: [],
    segFronting: true
};

const centro = {
    domain: 'centro.example',
    mxIds: [{ host: 'mx.centro.example', type: 'self', name: 'mx.centro.example' }],
    mxIps: { 'mx.centro.example': ['198.51.100.17'] },
    autodiscover: { cname: 'phpnodes.hosting.sgai.centro.example', ips: ['198.51.100.134'], status: 'ok' },
    ipIntel: {
        '198.51.100.134': { ip: '198.51.100.134', asn: '766', asName: 'RedIRIS - Entidad Publica Empresarial Red.es, ES', ptr: 'phpnodes.hosting.sgai.centro.example' },
        '198.51.100.17': { ip: '198.51.100.17', asn: '766', asName: 'RedIRIS - Entidad Publica Empresarial Red.es, ES', ptr: 'smtpin.centro.example' }
    },
    dkimChains: []
};

const universidad = {
    domain: 'universidad.example',
    mxIds: [{ host: 'mxb-00000002.gslb.pphosted.com', type: 'seg', name: 'Proofpoint' }],
    autodiscover: { cname: null, ips: [], status: 'nxdomain' },
    dkimChains: [],
    segFronting: true
};

const movilidad = {
    domain: 'movilidad.example',
    mxIds: [{ host: 'aspmx.l.google.com', type: 'provider', name: 'Google Workspace' }],
    autodiscover: { cname: null, ips: [], status: 'nxdomain' },
    dkimChains: []
};

describe('classifyMailHosting — verdad-terreno medida en vivo', () => {
    it.each([
        ['operadora.example (SEG delante, buzones en M365)', operadora, 'cloud', 'm365'],
        ['grupomoda.example (tenant M365 + ASN propio)', grupomoda, 'hybrid', 'm365'],
        ['institucion.example (tenant M365 + autodiscover propio)', institucion, 'hybrid', 'm365'],
        ['tiendas.example (ASN propio, sin tenant)', tiendas, 'on_premise', 'own'],
        ['centro.example (MX propio + autodiscover propio)', centro, 'on_premise', 'own'],
        ['universidad.example (sin señales)', universidad, 'undetermined', 'unknown'],
        ['movilidad.example (Google Workspace)', movilidad, 'cloud', 'google']
    ])('%s', (_label, signals, kind, platform) => {
        const r = classifyMailHosting(signals);
        expect(r.kind).toBe(kind);
        expect(r.platform).toBe(platform);
    });

    it('extrae el tenant de M365 del CNAME de DKIM', () => {
        expect(classifyMailHosting(grupomoda).tenant).toBe('grupomodacorp.onmicrosoft.com');
        expect(classifyMailHosting(institucion).tenant).toBe('institucioncorp.onmicrosoft.com');
    });

    it('un tenant visto en dos selectores cuenta UNA vez (es el mismo hecho)', () => {
        // grupomoda publica selector1 y selector2 hacia el mismo tenant. Contarlos como
        // evidencia independiente inflaría la confianza sin aportar información nueva.
        const r = classifyMailHosting(grupomoda);
        const tenantSignals = r.evidence.filter(e => e.signal === 'dkim_tenant_m365');
        expect(tenantSignals).toHaveLength(1);
    });

    it('la confianza de un híbrido no supera la de su mitad más débil', () => {
        const r = classifyMailHosting(institucion);
        expect(r.kind).toBe('hybrid');
        expect(r.confidence).toBeLessThanOrEqual(0.9);
    });
});

describe('classifyMailHosting — reglas negativas (falsos positivos que NO debe cometer)', () => {
    it('la ausencia de autodiscover NO es indicio de servidor propio', () => {
        // autodiscover es un protocolo de Microsoft: Google Workspace no lo publica nunca.
        const r = classifyMailHosting(movilidad);
        expect(r.kind).toBe('cloud');
        expect(r.evidence.some(e => e.signal.startsWith('autodiscover_own'))).toBe(false);
        expect(r.notes.map(n => n.key)).toContain('no_autodiscover');
    });

    it('un SEG en el MX no decide dónde están los buzones, y se avisa de ello', () => {
        // Mismo gateway delante, veredictos opuestos: esa es justo la razón del módulo.
        expect(classifyMailHosting(operadora).kind).toBe('cloud');
        expect(classifyMailHosting(tiendas).kind).toBe('on_premise');
        expect(classifyMailHosting(operadora).notes.map(n => n.key)).toContain('seg_fronting');
    });

    it('una IP detrás de un CDN NO se lee como infraestructura propia', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mx.proveedor.net', type: 'seg', name: 'X' }],
            autodiscover: { cname: null, ips: ['104.16.1.1'], status: 'ok' },
            ipIntel: { '104.16.1.1': { ip: '104.16.1.1', asn: '13335', asName: 'CLOUDFLARENET', ptr: null } }
        });
        expect(r.kind).toBe('undetermined');
        expect(r.notes.map(n => n.key)).toContain('cdn_asn');
    });

    it('un CNAME propio de autodiscover detrás de un CDN no fabrica un híbrido fantasma', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'aspmx.l.google.com', type: 'provider', name: 'Google Workspace' }],
            googleDkim: true,
            autodiscover: { cname: 'wc.ejemplo.com', ips: ['104.16.1.1'], status: 'ok' },
            ipIntel: { '104.16.1.1': { ip: '104.16.1.1', asn: '13335', asName: 'CLOUDFLARENET', ptr: null } }
        });
        expect(r.kind).toBe('cloud');
        expect(r.platform).toBe('google');
        expect(r.evidence.some(e => e.signal === 'autodiscover_own_domain')).toBe(false);
        expect(r.notes.map(n => n.key)).toContain('cdn_asn');
    });

    it('un ASN de hiperescalar por sí solo no basta para afirmar nube', () => {
        // AS8075 cubre Exchange Online y también las VM de Azure donde alguien corre
        // su propio Exchange: el peso está por debajo del umbral a propósito.
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [],
            autodiscover: { cname: null, ips: ['52.98.1.1'], status: 'ok' },
            ipIntel: { '52.98.1.1': { ip: '52.98.1.1', asn: '8075', asName: 'MICROSOFT', ptr: null } }
        });
        expect(r.kind).toBe('undetermined');
    });

    it('un MX propio por sí solo no basta: puede ser un CNAME a un hosting', () => {
        const solo = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mail.ejemplo.com', type: 'self', name: 'mail.ejemplo.com' }],
            autodiscover: { cname: null, ips: [], status: 'nxdomain' }
        });
        expect(solo.kind).toBe('undetermined');

        // Con la IP en un ASN que no es de nadie conocido, ya sí.
        const conAsn = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mail.ejemplo.com', type: 'self', name: 'mail.ejemplo.com' }],
            mxIps: { 'mail.ejemplo.com': ['198.51.100.7'] },
            ipIntel: { '198.51.100.7': { ip: '198.51.100.7', asn: '64500', asName: 'ALGO LOCAL', ptr: null } },
            autodiscover: { cname: null, ips: [], status: 'nxdomain' }
        });
        expect(conAsn.kind).toBe('on_premise');
    });

    it('un fallo de DNS no se presenta como ausencia de registros', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [],
            autodiscover: { cname: null, ips: [], status: 'unavailable' }
        });
        expect(r.kind).toBe('undetermined');
        expect(r.incomplete).toBe(true);
        expect(r.notes.map(n => n.key)).toContain('dns_incomplete');
        expect(r.notes.map(n => n.key)).not.toContain('no_autodiscover');
    });

    it('un certificado en CT nunca sostiene solo un veredicto', () => {
        const r = classifyMailHosting({
            domain: 'universidad.example',
            mxIds: [{ host: 'mxb.pphosted.com', type: 'seg', name: 'Proofpoint' }],
            autodiscover: { cname: null, ips: [], status: 'nxdomain' },
            ctHostnames: ['owa.universidad.example', 'webmail.universidad.example']
        });
        expect(r.kind).toBe('undetermined');
    });
});

describe('classifyMailHosting — otros casos', () => {
    it('detecta alojamiento en un tercero', () => {
        const r = classifyMailHosting({
            domain: 'pyme.es',
            mxIds: [],
            autodiscover: { cname: null, ips: ['51.83.1.1'], status: 'ok' },
            ipIntel: { '51.83.1.1': { ip: '51.83.1.1', asn: '16276', asName: 'OVH SAS', ptr: null } }
        });
        expect(r.kind).toBe('hosted_third_party');
        expect(r.platform).toBe('hosted');
        expect(r.hoster).toBe('OVH SAS');
    });

    it('DANE delata un MTA autogestionado', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mail.ejemplo.com', type: 'self', name: 'mail.ejemplo.com' }],
            autodiscover: { cname: null, ips: [], status: 'nxdomain' },
            daneRecords: { 'mail.ejemplo.com': ['3 1 1 abc'] }
        });
        expect(r.kind).toBe('on_premise');
        expect(r.evidence.some(e => e.signal === 'dane')).toBe(true);
    });

    it('un PTR de línea fija de cliente cuenta como señal débil', () => {
        const r = classifyMailHosting(grupomoda);
        expect(r.evidence.some(e => e.signal === 'ptr_isp_static')).toBe(true);
    });

    it('sin señal alguna devuelve undetermined y evidencia vacía', () => {
        const r = classifyMailHosting({ domain: 'vacio.com' });
        expect(r.kind).toBe('undetermined');
        expect(r.confidence).toBe(0);
        expect(r.evidence).toEqual([]);
    });

    it('tolera una entrada vacía sin reventar', () => {
        expect(() => classifyMailHosting()).not.toThrow();
        expect(classifyMailHosting().kind).toBe('undetermined');
    });

    it('google._domainkey confirma buzones en Google Workspace (nube) incluso detrás de un SEG', () => {
        const r = classifyMailHosting({ domain: 'ejemplo.com', googleDkim: true, segFronting: true });
        expect(r.platform).toBe('google');
        expect(r.kind).toBe('cloud');
        expect(r.confidence).toBe(0.8);
        expect(r.evidence).toEqual([{ signal: 'dkim_google', value: 'google._domainkey', weight: 0.8 }]);
    });
});

describe('asnMatchesBrand', () => {
    it('reconoce el ASN de la propia empresa', () => {
        expect(asnMatchesBrand('AS_GRUPOMODA - GRUPO MODA, ES', 'grupomoda.example')).toBe(true);
        expect(asnMatchesBrand('ASTIENDAS - Tiendas S.A, ES', 'tiendas.example')).toBe(true);
    });

    it('no empareja el ASN de un operador ajeno', () => {
        // Contraejemplo real: centro.example anuncia desde RedIRIS, no desde un ASN propio.
        expect(asnMatchesBrand('RedIRIS - Entidad Publica Empresarial Red.es, ES', 'centro.example')).toBe(false);
        expect(asnMatchesBrand('COLT - COLT Technology Services Group Limited, GB', 'institucion.example')).toBe(false);
    });

    it('rechaza etiquetas cortas o genéricas, que emparejarían por casualidad', () => {
        expect(asnMatchesBrand('MAILGUN', 'mail.com')).toBe(false);
        expect(asnMatchesBrand('CLOUDFLARENET', 'cloud.es')).toBe(false);
        expect(asnMatchesBrand('ABC NETWORKS', 'abc.es')).toBe(false);
    });

    it('tolera entradas vacías', () => {
        expect(asnMatchesBrand(null, 'grupomoda.example')).toBe(false);
        expect(asnMatchesBrand('AS_GRUPOMODA', '')).toBe(false);
    });
});

describe('hostingLevel', () => {
    it('usa los mismos cortes que el resto de la interfaz', () => {
        expect(hostingLevel(0.9)).toBe('alta');
        expect(hostingLevel(0.85)).toBe('alta');
        expect(hostingLevel(0.6)).toBe('media');
        expect(hostingLevel(0.55)).toBe('media');
        expect(hostingLevel(0.3)).toBe('baja');
        expect(hostingLevel(0)).toBe('baja');
    });
});

describe('classifyMailHosting — ramas de desempate', () => {
    it('si autodiscover ya resolvió a la nube, sus IPs no fabrican una pata on-premise', () => {
        // Riesgo real: operadora.example apunta autodiscover a Microsoft, pero si alguna de
        // esas IPs cayera en un ASN llamado "OPERADORA", el emparejamiento por marca
        // inventaría un híbrido que no existe. El extremo está en la nube: punto.
        const r = classifyMailHosting({
            domain: 'operadora.example',
            mxIds: [],
            autodiscover: { cname: 'autodiscover.outlook.com', ips: ['1.2.3.4'], status: 'ok' },
            ipIntel: { '1.2.3.4': { ip: '1.2.3.4', asn: '3352', asName: 'OPERADORA DE EJEMPLO', ptr: 'algo.operadora.example' } }
        });
        expect(r.kind).toBe('cloud');
        expect(r.evidence.some(e => e.signal.startsWith('autodiscover_own'))).toBe(false);
    });

    it('un proveedor cloud que no es Microsoft ni Google queda como plataforma genérica', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mx.zoho.com', type: 'provider', name: 'Zoho Mail' }],
            autodiscover: { cname: null, ips: [], status: 'nxdomain' }
        });
        expect(r.kind).toBe('cloud');
        expect(r.platform).toBe('cloud');
    });

    it('si Cymru no da nombre de organización, se usa el del diccionario', () => {
        const r = classifyMailHosting({
            domain: 'pyme.es',
            mxIds: [],
            autodiscover: { cname: null, ips: ['51.83.1.1'], status: 'ok' },
            ipIntel: { '51.83.1.1': { ip: '51.83.1.1', asn: '16276', asName: null, ptr: null } }
        });
        expect(r.hoster).toBe('OVH');
    });

    it('un CNAME de DKIM sin nombre de tenant sigue contando como señal', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [],
            autodiscover: { cname: null, ips: [], status: 'nxdomain' },
            dkimChains: [{ selector: 'selector1', cname: 'sel1._domainkey.x.dkim.mail.microsoft', hasKey: true }]
        });
        expect(r.tenant).toBeNull();
        expect(r.evidence.some(e => e.signal === 'dkim_tenant_m365')).toBe(true);
        expect(r.platform).toBe('m365');
    });

    it('Certificate Transparency sí refuerza cuando hay otra señal que la sostenga', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mail.ejemplo.com', type: 'self', name: 'mail.ejemplo.com' }],
            mxIps: { 'mail.ejemplo.com': ['198.51.100.7'] },
            ipIntel: { '198.51.100.7': { ip: '198.51.100.7', asn: '64500', asName: 'LOCAL', ptr: null } },
            autodiscover: { cname: null, ips: [], status: 'nxdomain' },
            ctHostnames: ['owa.ejemplo.com', 'www.otrodominio.com']
        });
        expect(r.kind).toBe('on_premise');
        expect(r.evidence.some(e => e.signal === 'ct_onprem_host')).toBe(true);
    });

    it('un híbrido sin plataforma cloud identificada se etiqueta como infraestructura propia', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ host: 'mx.zoho.com', type: 'provider', name: 'Zoho Mail' }],
            autodiscover: { cname: 'correo.ejemplo.com', ips: [], status: 'ok' }
        });
        expect(r.kind).toBe('hybrid');
        expect(r.platform).toBe('own');
    });

    it('un MX propio identificado solo por nombre también cuenta', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [{ type: 'self', name: 'mail.ejemplo.com' }],
            autodiscover: { cname: null, ips: [], status: 'nxdomain' },
            daneRecords: { 'mail.ejemplo.com': ['3 1 1 abc'] }
        });
        expect(r.evidence.some(e => e.signal === 'mx_self')).toBe(true);
    });

    it('una IP de autodiscover sin inteligencia disponible no aporta ni resta', () => {
        const r = classifyMailHosting({
            domain: 'ejemplo.com',
            mxIds: [],
            autodiscover: { cname: null, ips: ['203.0.113.9'], status: 'ok' }
        });
        expect(r.kind).toBe('undetermined');
        expect(r.evidence).toEqual([]);
    });
});

describe('DANE ya no implica MTA propio (Microsoft 365 publica TLSA)', () => {
    it('TLSA en un MX de Microsoft 365 (*.mx.microsoft) no cuenta como infraestructura propia', () => {
        const r = classifyMailHosting({
            domain: 'contoso.com',
            mxIds: [{ host: 'contoso-com.l-v1.mx.microsoft', type: 'provider', name: 'Microsoft 365' }],
            autodiscover: { cname: 'autodiscover.outlook.com', ips: [], status: 'ok' },
            daneRecords: { 'contoso-com.l-v1.mx.microsoft': ['3 1 1 abc'] }
        });
        expect(r.evidence.some(e => e.signal === 'dane')).toBe(false);
        expect(r.kind).toBe('cloud');
        expect(r.platform).toBe('m365');
    });

    it('el autodiscover bajo una marca corta de ccTLD es propio (sin heurística de raíz)', () => {
        const r = classifyMailHosting({
            domain: 'ine.es',
            mxIds: [{ host: 'mx.ine.es', type: 'self', name: 'mx.ine.es' }],
            autodiscover: { cname: 'correo.ine.es', ips: [], status: 'ok' }
        });
        expect(r.evidence.some(e => e.signal === 'autodiscover_own_domain')).toBe(true);
    });
});

describe('classifyMailHosting: tenant de Microsoft Entra (v5.2)', () => {
    const tenant = { status: 'found', id: 't-1', region: 'EU', cloud: 'microsoftonline.com' };

    it('solo, no sostiene la nube: google.com también tiene tenant', () => {
        const r = classifyMailHosting({ domain: 'acme.com', entraTenant: tenant });
        expect(r.kind).toBe('undetermined');
        expect(r.entraTenant).toEqual({ id: 't-1', region: 'EU', cloud: 'microsoftonline.com' });
        expect(r.evidence.map(e => e.signal)).toEqual(['entra_tenant']);
    });

    it('refuerza una pista de nube que ya existía', () => {
        const base = { domain: 'acme.com', autodiscover: { cname: null, ips: ['40.1.1.1'], status: 'ok' }, ipIntel: { '40.1.1.1': { ip: '40.1.1.1', asn: '8075', asName: 'MICROSOFT-CORP' } } };
        const sin = classifyMailHosting(base);
        const con = classifyMailHosting({ ...base, entraTenant: tenant });
        expect(sin.kind).toBe('undetermined');
        expect(con.kind).toBe('cloud');
        expect(con.confidence).toBeGreaterThan(sin.confidence);
    });

    it('"sin tenant" o "no disponible" no aportan nada', () => {
        for (const entraTenant of [{ status: 'none' }, { status: 'unavailable' }, null]) {
            const r = classifyMailHosting({ domain: 'acme.com', entraTenant });
            expect(r.entraTenant).toBeUndefined();
            expect(r.evidence).toEqual([]);
        }
    });

    it('NO suma confianza a buzones confirmados en Google Workspace ni en otro proveedor distinto de Microsoft', () => {
        const googleSin = classifyMailHosting(movilidad);
        const googleCon = classifyMailHosting({ ...movilidad, entraTenant: tenant });
        expect(googleCon.platform).toBe('google');
        expect(googleCon.confidence).toBe(googleSin.confidence);
        expect(googleCon.evidence.some(e => e.signal === 'entra_tenant')).toBe(false);
        expect(googleCon.entraTenant).toEqual({ id: 't-1', region: 'EU', cloud: 'microsoftonline.com' });

        const zoho = { domain: 'acme.com', mxIds: [{ host: 'mx.zoho.com', type: 'provider', name: 'Zoho Mail' }] };
        const zohoCon = classifyMailHosting({ ...zoho, entraTenant: tenant });
        expect(zohoCon.evidence.some(e => e.signal === 'entra_tenant')).toBe(false);
        expect(zohoCon.confidence).toBe(classifyMailHosting(zoho).confidence);
    });
});
