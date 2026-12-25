import { describe, it, expect } from 'vitest';
import { generateLookalikes, classifyLookalike, lookalikeOwnershipReason, ownershipLinks, extractDmarcReportAddrs, extractVerificationTokens, isDeliverableMx, assessLookalikeRisk, lookalikeSpfSenders, lookalikeMxProfile } from './lookalike.js';

describe('generateLookalikes', () => {
    const domains = (list) => list.map(c => c.domain);

    it('empieza por los cambios de TLD y mete el país en el nombre', () => {
        const list = generateLookalikes('acme.es');
        expect(list[0]).toEqual({ domain: 'acme.com', technique: 'tld' });
        expect(domains(list)).toContain('acme-es.com');
        expect(domains(list)).toContain('acmees.com');
        expect(domains(list)).not.toContain('acme.es');
    });

    it('cubre homoglifos, omisión, transposición, repetición y guion', () => {
        const list = generateLookalikes('acme.es');
        const byTechnique = (t) => list.filter(c => c.technique === t).map(c => c.domain);
        expect(byTechnique('homoglyph')).toContain('acrne.es');
        expect(byTechnique('omission')).toContain('acm.es');
        expect(byTechnique('transposition')).toContain('amce.es');
        expect(byTechnique('repetition')).toContain('accme.es');
        expect(byTechnique('hyphenation')).toContain('ac-me.es');
    });

    it('trabaja sobre el dominio registrable, no sobre el subdominio', () => {
        const list = generateLookalikes('mail.acme.com');
        expect(domains(list)).toContain('acme.es');
        expect(domains(list).some(d => d.startsWith('mail'))).toBe(false);
    });

    it('conserva los sufijos compuestos', () => {
        const list = generateLookalikes('acme.co.uk');
        expect(domains(list)).toContain('acme.com');
        expect(domains(list)).toContain('acme-couk.com');
        expect(domains(list)).toContain('acm.co.uk');
    });

    it('solo genera nombres válidos, sin repetir y como mucho `max`', () => {
        const list = generateLookalikes('a-very-long-company-name.com', { max: 30 });
        expect(list.length).toBeLessThanOrEqual(30);
        expect(new Set(domains(list)).size).toBe(list.length);
        for (const { domain } of list) {
            const label = domain.split('.')[0];
            expect(label).toMatch(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/);
            expect(label).not.toContain('--');
        }
    });

    it('no omite letras en nombres de menos de 4', () => {
        expect(generateLookalikes('ing.com').some(c => c.technique === 'omission')).toBe(false);
    });

    it('devuelve una lista vacía con una entrada sin dominio', () => {
        expect(generateLookalikes('')).toEqual([]);
        expect(generateLookalikes('localhost')).toEqual([]);
    });
});

describe('classifyLookalike', () => {
    const baseline = { domain: 'acme.es', mx: ['mx1.acme.es', 'acme-es.mail.protection.outlook.com'], ns: ['ns1.dns.net', 'ns2.dns.net'] };

    it('ajeno con MX: puede recibir correo', () => {
        expect(classifyLookalike({ mx: ['mx.evil.example'], ns: ['ns1.evil.example'] }, baseline)).toBe('mx');
    });

    it('registrado sin MX', () => {
        expect(classifyLookalike({ mx: [], ns: ['ns1.parking.example'] }, baseline)).toBe('registered');
    });

    it('con los mismos MX que el auditado: probablemente propio', () => {
        expect(classifyLookalike({ mx: ['acme-es.mail.protection.outlook.com'], ns: [] }, baseline)).toBe('own');
    });

    it('los MX que comparte todo cliente de Google, Zoho, Mimecast… no prueban que sea propio', () => {
        const google = { domain: 'acme.es', mx: ['aspmx.l.google.com', 'alt1.aspmx.l.google.com', 'alt2.aspmx.l.google.com'], ns: ['ns1.dns.net'] };
        expect(classifyLookalike({ mx: ['aspmx.l.google.com', 'alt1.aspmx.l.google.com'], ns: ['ns1.evil.example'] }, google)).toBe('mx');
        expect(classifyLookalike({ mx: ['smtp.google.com'], ns: [] }, { domain: 'acme.es', mx: ['smtp.google.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['eu-smtp-inbound-1.mimecast.com'], ns: [] }, { domain: 'acme.es', mx: ['eu-smtp-inbound-1.mimecast.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['poster1i.iberlayer.com'], ns: [] }, { domain: 'acme.es', mx: ['poster1i.iberlayer.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['mx01.hornetsecurity.com'], ns: [] }, { domain: 'acme.es', mx: ['mx01.hornetsecurity.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['mx.spamexperts.com'], ns: [] }, { domain: 'acme.es', mx: ['mx.spamexperts.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['cluster4.eu.messagelabs.com'], ns: [] }, { domain: 'acme.es', mx: ['cluster4.eu.messagelabs.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['mx-01-eu-central-1.prod.hydra.sophos.com'], ns: [] }, { domain: 'acme.es', mx: ['mx-01-eu-central-1.prod.hydra.sophos.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['eu-esec-01.heimdalsecurity.com'], ns: [] }, { domain: 'acme.es', mx: ['eu-esec-01.heimdalsecurity.com'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['mailstream-eu1.mxrecord.io'], ns: [] }, { domain: 'acme.es', mx: ['mailstream-eu1.mxrecord.io'] })).toBe('mx');
        expect(classifyLookalike({ mx: ['in.tmes.trendmicro.eu'], ns: [] }, { domain: 'acme.es', mx: ['in.tmes.trendmicro.eu'] })).toBe('mx');
        // El subdominio de TMES por cliente sí identifica al dueño.
        expect(classifyLookalike({ mx: ['acme-es.in.tmes.trendmicro.eu'], ns: [] }, { domain: 'acme.es', mx: ['acme-es.in.tmes.trendmicro.eu'] })).toBe('own');
        // Uno de este cliente junto a los compartidos sí cuenta.
        expect(classifyLookalike({ mx: ['aspmx.l.google.com', 'mail.acme.es'], ns: [] }, google)).toBe('own');
    });

    it('los NS por defecto de un registrador no prueban que sea propio', () => {
        const gd = { domain: 'acme.es', mx: [], ns: ['ns01.domaincontrol.com', 'ns02.domaincontrol.com'] };
        expect(classifyLookalike({ mx: ['mx.evil.example'], ns: ['ns02.domaincontrol.com', 'ns01.domaincontrol.com'] }, gd)).toBe('mx');
        expect(classifyLookalike({ mx: ['mx.evil.example'], ns: ['dns1.p03.nsone.net', 'dns2.p03.nsone.net'] }, { domain: 'acme.es', ns: ['dns1.p03.nsone.net', 'dns2.p03.nsone.net'] })).toBe('own');
    });

    it('con MX que cuelgan del dominio auditado: propio', () => {
        expect(classifyLookalike({ mx: ['mail.acme.es.'], ns: [] }, baseline)).toBe('own');
    });

    it('con el mismo juego de NS, en cualquier orden: propio', () => {
        expect(classifyLookalike({ mx: ['mx.otro.example'], ns: ['NS2.dns.net.', 'ns1.dns.net'] }, baseline)).toBe('own');
    });

    it('con el SPF delegado (redirect) o los informes DMARC al auditado: propio', () => {
        expect(classifyLookalike({ mx: ['mx.otro.example'], ns: [], links: ownershipLinks(['v=spf1 redirect=_spf.acme.es'], []) }, baseline)).toBe('own');
        expect(classifyLookalike({ mx: ['mx.otro.example'], ns: [], links: ownershipLinks([], ['v=DMARC1; p=reject; rua=mailto:dmarc@acme.es']) }, baseline)).toBe('own');
    });

    it('un include: al auditado NO prueba nada: es lo normal si el auditado es un proveedor', () => {
        const links = ownershipLinks(['v=spf1 include:_spf.acme.es -all'], []);
        expect(links).toEqual([]);
        expect(classifyLookalike({ mx: ['mx.otro.example'], ns: [], links }, baseline)).toBe('mx');
    });

    it('un MX que no es un host ("300 ~.") no entrega correo', () => {
        expect(isDeliverableMx('~')).toBe(false);
        expect(isDeliverableMx('mail.evil.example.')).toBe(true);
        expect(classifyLookalike({ mx: ['~'], ns: [] }, baseline)).toBe('registered');
    });

    it('compartir solo uno de los NS no basta', () => {
        expect(classifyLookalike({ mx: ['mx.otro.example'], ns: ['ns1.dns.net', 'ns9.other.net'] }, baseline)).toBe('mx');
    });
});

describe('assessLookalikeRisk (veredicto por reglas fijas)', () => {
    const mx = (over) => ({ domain: 'x.com', kind: 'mx', technique: 'tld', mx: ['mail.x.com'], spf: null, ...over });
    const keys = (r) => r.reasons.map(x => x.key);

    it('acme.online: registrado hace un mes, pero solo reenvía y no puede enviar → medio', () => {
        const r = assessLookalikeRisk(mx({
            domain: 'acme.online', mx: ['eforward1.registrar-servers.com', 'eforward2.registrar-servers.com'],
            spf: 'v=spf1 include:spf.efwd.registrar-servers.com ~all',
            age: { status: 'new', registered: '2026-09-16T00:00:00Z', days: 34 }, cert: { status: 'active', days: 34 }
        }));
        expect(r.level).toBe('medium');
        expect(keys(r)).toEqual(['new', 'forwarding', 'no_send']);
    });

    it('nuevo y con capacidad de enviar correo autenticado → alto', () => {
        const age = { status: 'new', days: 34 };
        expect(assessLookalikeRisk(mx({ mx: ['smtp.google.com'], age })).level).toBe('high');
        expect(assessLookalikeRisk(mx({ spf: 'v=spf1 ip4:192.0.2.1 -all', age })).level).toBe('high');
        // Si no se pudo leer su SPF, no se afirma que pueda.
        expect(assessLookalikeRisk(mx({ spf: undefined, age })).level).toBe('medium');
    });

    it('con más de 5 años baja un nivel; con menos, no', () => {
        const spf = 'v=spf1 include:_spf.google.com -all';
        const old = (days) => ({ status: 'old', registered: '2015-01-01T00:00:00Z', days });
        expect(assessLookalikeRisk(mx({ spf, age: old(5 * 365) })).level).toBe('low');
        expect(assessLookalikeRisk(mx({ spf, age: old(5 * 365 - 1) })).level).toBe('medium');
        expect(assessLookalikeRisk(mx({ spf, technique: 'homoglyph', age: old(4000) })).level).toBe('medium');
        expect(assessLookalikeRisk(mx({ spf, technique: 'homoglyph', age: old(400) })).level).toBe('high');
    });

    it('amce.app: buzones en Google, registrado hace meses → medio', () => {
        const r = assessLookalikeRisk(mx({
            domain: 'amce.app', technique: 'transposition', mx: ['smtp.google.com'], spf: 'v=spf1 include:_spf.google.com ~all',
            age: { status: 'old', registered: '2026-01-27T00:00:00Z', days: 266 }
        }));
        expect(r).toEqual({ level: 'medium', reasons: [{ key: 'mailbox', provider: 'Google Workspace' }, { key: 'old', registered: '2026-01-27T00:00:00Z' }] });
    });

    it('acm.app: de 2018 y solo reenvía (su `mx` en el SPF son los reenviadores) → bajo', () => {
        const r = assessLookalikeRisk(mx({
            domain: 'acm.app', technique: 'omission', mx: ['fwd1.porkbun.com', 'fwd2.porkbun.com'], spf: 'v=spf1 mx include:_spf.porkbun.com ~all',
            age: { status: 'old', registered: '2018-05-08T00:00:00Z', days: 3087 }, cert: { status: 'recent', days: 26 }
        }));
        expect(r.level).toBe('low');
        expect(keys(r)).toEqual(['forwarding', 'no_send', 'old']);
    });

    it('acme.io: reenvío de Cloudflare, sin fecha de registro → bajo, y lo dice', () => {
        const r = assessLookalikeRisk(mx({
            domain: 'acme.io', mx: ['route1.mx.cloudflare.net', 'route2.mx.cloudflare.net'], spf: 'v=spf1 include:_spf.mx.cloudflare.net ~all',
            age: { status: 'unknown' }, cert: { status: 'recent', days: 30 }
        }));
        expect(r.level).toBe('low');
        expect(keys(r)).toEqual(['forwarding', 'no_send', 'age_unknown']);
    });

    it('un certificado reciente en un dominio nuevo se suma a los motivos', () => {
        const r = assessLookalikeRisk(mx({ spf: 'v=spf1 a -all', age: { status: 'new', days: 5 }, cert: { status: 'recent', days: 2 } }));
        expect(r.level).toBe('high');
        expect(keys(r).slice(0, 2)).toEqual(['new', 'cert_new']);
    });

    it('un homoglifo que puede enviar es alto aunque no sea nuevo; uno que no puede, no', () => {
        const old = { status: 'old', registered: '2025-01-01T00:00:00Z', days: 600 };
        expect(assessLookalikeRisk(mx({ technique: 'homoglyph', spf: 'v=spf1 ip4:192.0.2.1 -all', age: old })).level).toBe('high');
        expect(assessLookalikeRisk(mx({ technique: 'homoglyph', mx: ['acrne-com.mail.protection.outlook.com'], age: old })).level).toBe('high');
        expect(assessLookalikeRisk(mx({ technique: 'homoglyph', spf: 'v=spf1 -all', age: old })).level).toBe('low');
    });

    it('aparcado: bajo, o medio si se registró hace poco', () => {
        expect(assessLookalikeRisk(mx({ mx: ['park-mx.above.com'], age: { status: 'old', registered: '2010-01-01T00:00:00Z' } })).level).toBe('low');
        expect(assessLookalikeRisk(mx({ mx: ['park-mx.above.com'], age: { status: 'new', days: 3 } })).level).toBe('medium');
    });

    it('sin fecha de registro, un primer certificado de hace días lo sube a medio', () => {
        const r = assessLookalikeRisk(mx({ mx: ['route1.mx.cloudflare.net'], age: { status: 'unknown' }, cert: { status: 'recent', days: 4, firstSeen: '2026-10-16T00:00:00Z', firstSeenDays: 4 } }));
        expect(r.level).toBe('medium');
        expect(keys(r)[0]).toBe('first_cert');
        // Con un historial largo, no.
        expect(assessLookalikeRisk(mx({ mx: ['route1.mx.cloudflare.net'], age: { status: 'unknown' }, cert: { status: 'recent', days: 4, firstSeenDays: 900 } })).level).toBe('low');
    });

    it('sin SPF no puede enviar autenticado; si la consulta falló, no se afirma que no tenga', () => {
        expect(keys(assessLookalikeRisk(mx({ spf: null })))).toEqual(['receives', 'no_spf']);
        expect(keys(assessLookalikeRisk(mx({ spf: undefined })))).toEqual(['receives', 'spf_unknown']);
    });

    it('mientras falta la fecha de registro, "evaluando", salvo que ya sea alto', () => {
        expect(assessLookalikeRisk(mx({ age: { status: 'checking' } })).level).toBe('pending');
        expect(assessLookalikeRisk(mx({ technique: 'homoglyph', spf: 'v=spf1 a -all', age: { status: 'checking' } })).level).toBe('high');
        // Más allá del máximo de consultas RDAP no hay `age`: se evalúa con lo que hay.
        expect(assessLookalikeRisk(mx({ spf: 'v=spf1 include:sendgrid.net -all' })).level).toBe('medium');
    });

    it('propio y registrado sin MX', () => {
        expect(assessLookalikeRisk({ kind: 'own', mx: ['mx1.acme.es'] })).toEqual({ level: 'own', reasons: [{ key: 'own' }] });
        expect(assessLookalikeRisk({ kind: 'registered', mx: [] })).toEqual({ level: 'low', reasons: [{ key: 'no_mx' }] });
    });
});

describe('lookalikeSpfSenders y lookalikeMxProfile', () => {
    it('solo cuentan los mecanismos que autorizan (+), sin los reenviadores', () => {
        expect(lookalikeSpfSenders('v=spf1 include:_spf.google.com include:spf.efwd.registrar-servers.com ~all', 'server')).toEqual(['Google Workspace']);
        expect(lookalikeSpfSenders('v=spf1 ip4:192.0.2.1 a mx -all', 'server')).toEqual(['servers']);
        expect(lookalikeSpfSenders('v=spf1 ~include:_spf.google.com ?a -all', 'server')).toEqual([]);
        expect(lookalikeSpfSenders('v=spf1 include:raro.example -all', 'server')).toEqual(['raro.example']);
        expect(lookalikeSpfSenders(null, 'server')).toEqual([]);
    });

    it('`mx` no autoriza un envío propio si el MX solo reenvía o aparca', () => {
        expect(lookalikeSpfSenders('v=spf1 mx -all', 'forwarding')).toEqual([]);
        expect(lookalikeSpfSenders('v=spf1 mx -all', 'parking')).toEqual([]);
    });

    it('distingue buzones, reenvío, aparcamiento y servidor', () => {
        expect(lookalikeMxProfile(['aspmx.l.google.com'], 'a.com')).toEqual({ kind: 'mailbox', provider: 'Google Workspace' });
        expect(lookalikeMxProfile(['fwd1.porkbun.com', 'fwd2.porkbun.com'], 'a.com')).toEqual({ kind: 'forwarding' });
        expect(lookalikeMxProfile(['park-mx.above.com'], 'a.com')).toEqual({ kind: 'parking' });
        expect(lookalikeMxProfile(['fwd1.porkbun.com', 'park-mx.above.com'], 'a.com')).toBeTruthy();
        // Un reenviador junto a un servidor cualquiera ya no es "solo reenvío".
        expect(lookalikeMxProfile(['fwd1.porkbun.com', 'mail.a.com'], 'a.com')).toEqual({ kind: 'server' });
    });
});

describe('técnicas ampliadas de lookalike (affix, keyboard, idn_homoglyph)', () => {
    it('genera afijos BEC, errores de teclado QWERTY y homoglifos IDN en Punycode', () => {
        const list = generateLookalikes('acme.com', { max: 120 });
        const byTech = (tech) => list.filter(x => x.technique === tech).map(x => x.domain);
        expect(byTech('affix')).toContain('acme-pay.com');
        expect(byTech('affix')).toContain('secure-acme.com');
        expect(byTech('keyboard').length).toBeGreaterThan(0);
        expect(byTech('idn_homoglyph').some(d => d.startsWith('xn--'))).toBe(true);
    });

    it('evalúa idn_homoglyph que puede enviar correo como riesgo alto', () => {
        const r = assessLookalikeRisk({
            domain: 'xn--cme-7ea.com',
            technique: 'idn_homoglyph',
            kind: 'mx',
            mx: ['mail.evil.example'],
            spf: 'v=spf1 mx -all',
            ns: []
        });
        expect(r.level).toBe('high');
    });
});

describe('vínculo de propiedad por DMARC compartido y tokens TXT', () => {
    it('extractDmarcReportAddrs ignora agregadores públicos compartidos y conserva destinos propios', () => {
        const addrs = extractDmarcReportAddrs([
            'v=DMARC1; p=quarantine; rua=mailto:a.n7ges0vy@sdmarc.net,mailto:dmarc@acme.dev!10m,mailto:dmarc_rua@emaildefense.proofpoint.com'
        ]);
        expect(addrs).toEqual(['dmarc@acme.dev']);
    });

    it('un parecido con el mismo destino de informes DMARC corporativo se marca como propio (dmarc_shared)', () => {
        const baseline = {
            domain: 'acme.app',
            mx: ['aspmx.l.google.com'],
            ns: ['ns-200.awsdns-25.com'],
            dmarcAddrs: ['dmarc@acme.dev'],
            txtTokens: []
        };
        const candidate = {
            mx: ['aspmx.l.google.com'],
            ns: ['ns-1608.awsdns-09.co.uk'],
            dmarcAddrs: extractDmarcReportAddrs(['v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.dev'])
        };
        expect(lookalikeOwnershipReason(candidate, baseline)).toBe('dmarc_shared');
        expect(classifyLookalike(candidate, baseline)).toBe('own');
        expect(assessLookalikeRisk({ kind: 'own', ownReason: 'dmarc_shared', mx: candidate.mx })).toEqual({
            level: 'own',
            reasons: [{ key: 'own_dmarc' }]
        });
    });

    it('un parecido con otro destinatario en un proveedor gratuito NO se marca como propio por compartir dominio freemail', () => {
        const baseline = { domain: 'acme.com', mx: [], ns: [], dmarcAddrs: ['sec@gmail.com'], txtTokens: [] };
        expect(classifyLookalike({ mx: ['mx.evil.example'], dmarcAddrs: ['otro@gmail.com'] }, baseline)).toBe('mx');
        // Exactamente la misma dirección sí vincula.
        expect(lookalikeOwnershipReason({ mx: ['mx.evil.example'], dmarcAddrs: ['sec@gmail.com'] }, baseline)).toBe('dmarc_shared');
    });

    it('un parecido con un token de verificación TXT idéntico se marca como propio (txt_token)', () => {
        const token = 'google-site-verification=b_1ExiDtHPFyeUZZLDDQ3wN5-svPKtgn99ZMZSLjfBM';
        const baseline = {
            domain: 'perfumes.example',
            mx: ['mxa-008dc701.gslb.pphosted.com'],
            ns: ['ns1.phdns.es'],
            dmarcAddrs: [],
            txtTokens: extractVerificationTokens([token, 'MS=ms89636887'])
        };
        const candidate = {
            mx: ['spool.mail.gandi.net'],
            ns: ['ns-91-c.gandi.net'],
            txtTokens: extractVerificationTokens([token])
        };
        expect(lookalikeOwnershipReason(candidate, baseline)).toBe('txt_token');
        expect(classifyLookalike(candidate, baseline)).toBe('own');
        expect(assessLookalikeRisk({ kind: 'own', ownReason: 'txt_token', mx: candidate.mx })).toEqual({
            level: 'own',
            reasons: [{ key: 'own_txt' }]
        });
    });

    it('extractVerificationTokens descarta tokens cortos o sin prefijo conocido', () => {
        expect(extractVerificationTokens([
            'google-site-verification=corto',
            'otro-prefijo=12345678901234567890',
            'MS=ms123',
            'MS=ms89636887'
        ])).toEqual(['ms=ms89636887']);
    });

    it('audita si un parecido propio (detectado por DNS) está bloqueado defensivamente o abierto a suplantación', () => {
        const locked = assessLookalikeRisk({
            kind: 'own',
            ownReason: 'ns',
            mx: ['mx.acme.es'],
            spf: 'v=spf1 -all',
            dmarc: 'v=DMARC1; p=reject; rua=mailto:d@acme.es'
        });
        expect(locked).toEqual({ level: 'own', reasons: [{ key: 'own' }, { key: 'own_locked' }] });

        const exposed = assessLookalikeRisk({
            kind: 'own',
            ownReason: 'ns',
            mx: ['mx.acme.es'],
            spf: 'v=spf1 include:_spf.google.com ~all',
            dmarc: null
        });
        expect(exposed).toEqual({ level: 'own', reasons: [{ key: 'own' }, { key: 'own_spoofable' }] });
    });
});
