/**
 * awarenessDetector.js
 * Detecta plataformas de Security Awareness / Phishing Simulation a partir de DNS.
 * Usa DNS-over-HTTPS (Google/Cloudflare DoH) — browser-compatible, sin backend.
 *
 * Versión del diccionario: 2026-06-05
 * PUNTO CIEGO DOCUMENTADO: Microsoft Attack Simulation Training (Defender for O365)
 * y los allowlists por transport rule/Advanced Delivery NO dejan rastro DNS.
 * No son detectables por este módulo. Ver campo `notes` en el resultado.
 *
 * Exporta:
 *   detectAwarenessVendors(domain: string, opts?) → Promise<AwarenessResult>
 *   AWARENESS_FINGERPRINTS  (el diccionario, recargable)
 *   flattenSpf(domain)      (util; usa la capa DNS unificada de api.js)
 */

import { queryDNS } from './api.js';
import { extractTxtValue } from './parsers.js';
import { getCtNames } from './ct.js';
import { isAbortError } from './utils.js';

// ---------------------------------------------------------------------------
// 1. DICCIONARIO DE FINGERPRINTS
//    Cada vendor con detectableViaDns === false se documenta pero no se matchea.
//    Revisión de diciembre de 2026: se comprobó en DNS que los dominios de cada firma siguen
//    existiendo y siendo del vendor. Donde el vendor solo da sus IPs y dominios de envío a
//    sus clientes, la firma se queda con lo público y lo dice en `notes`.
// ---------------------------------------------------------------------------
export const AWARENESS_FINGERPRINTS = {
    knowbe4: {
        displayName: 'KnowBe4 (KSAT)',
        detectableViaDns: true,
        spfIncludes: ['_spf.psm.knowbe4.com'],                     // verificado
        spfIps: ['23.21.109.197', '23.21.109.212', '147.160.167.0/26'], // verificado
        dkimSigningDomains: ['training.knowbe4.com', 'eu.knowbe4.com'], // verificado US/EU
        dkimSelectors: ['psm', 'psm2', 'kb4', 'ksat'],             // selectores comunes de safelisting KnowBe4
        infraDomains: ['knowbe4.com'],                              // verificado
        assetDomains: [],
        relatedGatewaySpf: ['spf.us1.defend.egress.com'],          // KnowBe4 Defend (ex-Egress)
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['knowbe4.com'],
        txtPatterns: ['knowbe4-site-verification', 'knowbe4-domain-verification', 'psm.knowbe4.com'],
        cnameSubdomains: ['click', 'track', 'training', 'phishtest'],
        weights: {
            spfInclude: 0.9,
            spfIp: 0.85,
            dkim: 0.85,
            infraDomain: 0.5,
            gateway: 0.3,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.95,
        },
        notes: 'Los dominios de phishing simulado rotan; no hay lista pública fija.',
    },

    proofpointSat: {
        displayName: 'Proofpoint Security Awareness (ex-Wombat)',
        detectableViaDns: true,
        spfIncludes: [],           // No publica include universal; usa safelisting de IPs
        spfIps: [],                // las IPs solo están en su guía para clientes
        dkimSigningDomains: ['securityeducation.com'],
        dkimSelectors: ['pp1', 'pphosted', 'proofpoint'],          // selectores Proofpoint comunes
        infraDomains: ['securityeducation.com', 'ws01-securityeducation.com', 'proofpoint.com'],
        assetDomains: ['tslp.s3.amazonaws.com'],                   // verificado (imágenes de phish)
        relatedGatewaySpf: [],
        mxHint: 'pphosted',       // MX *.pphosted.com / *.ppe-hosted.com
        dmarcRuaHint: null,
        crtPatterns: ['securityeducation.com'],
        txtPatterns: ['proofpoint-verification', 'wombat-verification'],
        cnameSubdomains: ['click', 'track', 'simulate'],
        weights: {
            infraDomain: 0.7,
            assetDomain: 0.6,
            mxHint: 0.3,
            dkim: 0.8,
            crt: 0.5,
            txtVerify: 0.85,
            cname: 0.95,
        },
        notes: 'Detección principal por dominios de landing/assets + MX, no por SPF.',
    },

    cofensePhishme: {
        displayName: 'Cofense PhishMe',
        detectableViaDns: true,
        spfIncludes: [],           // SPF/DKIM se entregan POR CLIENTE vía soporte → no universal
        spfIps: [],
        dkimSigningDomains: ['cofense.com'],
        dkimSelectors: ['cofense'],                                // selector Cofense estándar
        infraDomains: ['cofense.com'],                             // verificado
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['cofense.com'],
        txtPatterns: ['cofense-domain-verification'],
        cnameSubdomains: ['phish', 'phishtest', 'report'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.95,
        },
        notes: 'Señal NO-DNS más fiable: botón "Cofense Reporter" + landings del cliente.',
    },

    mimecastAwareness: {
        displayName: 'Mimecast Awareness Training',
        detectableViaDns: true,
        spfIncludes: [],           // sin include propio del módulo de awareness
        spfIps: [],
        dkimSigningDomains: ['mimecast.com'],
        dkimSelectors: ['mimecast20190707', 'mimecast20210101', 'mimecast20230101', 'mimecast-key1'],
        infraDomains: [],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: 'mimecast',       // MX *.mimecast.com → gateway que bundlea awareness
        dmarcRuaHint: null,
        crtPatterns: ['mimecast.com'],
        txtPatterns: ['mimecast'],
        cnameSubdomains: ['training', 'awareness'],
        weights: {
            mxHint: 0.3,
            infraDomain: 0.6,
            dkim: 0.75,
            crt: 0.3,
            txtVerify: 0.8,
            cname: 0.9,
        },
        notes: 'Awareness viene bundleado con el gateway de correo Mimecast.',
    },

    sophosPhishThreat: {
        displayName: 'Sophos Phish Threat',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: ['sophos', 'sophosmail'],                   // selectores Sophos comunes
        infraDomains: [],          // phish.sophos.com y sophosmail.com ya no existen en DNS
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: 'sophos.com',
        dmarcRuaHint: null,
        crtPatterns: [],
        txtPatterns: ['sophos-domain-verification'],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            infraDomain: 0.6,
            mxHint: 0.25,
            dkim: 0.8,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.95,
        },
        notes: 'Sophos solo muestra sus dominios e IPs de envío dentro de Sophos Central: sin firma pública de infraestructura.',
    },

    hoxhunt: {
        displayName: 'Hoxhunt',
        detectableViaDns: true,
        spfIncludes: ['_spf.hoxhunt.com'],
        spfIps: ['193.3.183.0/25', '35.156.0.138'],
        dkimSigningDomains: ['hoxhunt.com'],
        dkimSelectors: ['hoxhunt'],
        infraDomains: ['hoxhunt.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['hoxhunt.com'],
        txtPatterns: ['hoxhunt-domain-verification'],
        cnameSubdomains: ['click', 'track', 'phish'],
        weights: {
            spfInclude: 0.85,
            spfIp: 0.75,
            dkim: 0.85,
            infraDomain: 0.6,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.95,
        },
        notes: 'Simulación adaptativa de phishing; incluye rangos IP dedicados, selector hoxhunt y verificación TXT.',
    },

    infosecIq: {
        displayName: 'Infosec IQ (Infosec Institute)',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: ['infosecinstitute.com', 'infoseciq.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['infoseciq.com'],
        txtPatterns: [],
        cnameSubdomains: ['training'],
        weights: {
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Sin lista pública de IPs ni dominios de envío: solo se reconocen los dominios del fabricante.',
    },

    barracudaAwareness: {
        displayName: 'Barracuda Security Awareness Training (PhishLine)',
        detectableViaDns: true,
        spfIncludes: ['phishline.com'],                            // _spf.phishline.com ya no existe
        spfIps: ['3.145.232.16/28'],                               // guía de allow list de Barracuda
        dkimSigningDomains: ['phishline.com'],
        dkimSelectors: ['phishline', 'barracuda'],
        infraDomains: ['phishline.com', 'barracudanetworks.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: 'barracudanetworks.com',
        dmarcRuaHint: null,
        crtPatterns: ['phishline.com'],
        txtPatterns: ['barracuda-phishline', 'phishline-verification'],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            spfInclude: 0.85,
            dkim: 0.8,
            infraDomain: 0.6,
            mxHint: 0.25,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.95,
        },
        notes: 'Barracuda recomienda autorizar su rango de IPs, no un include SPF.',
    },

    proofpointThreatSim: {
        displayName: 'Proofpoint Threat Simulation (ex-ThreatSim)',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: ['threatsim.com'],                           // verificado
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['threatsim.com'],
        txtPatterns: [],
        cnameSubdomains: ['simulate', 'phish'],
        weights: {
            infraDomain: 0.7,
            crt: 0.5,
            cname: 0.95,
        },
        notes: 'ThreatSim usa dominios rotativos; el dominio base es la señal más estable.',
    },

    // -----------------------------------------------------------------------
    // NUEVOS VENDORS DE AWARENESS
    // -----------------------------------------------------------------------

    terranovaFortra: {
        displayName: 'Terranova Security (Fortra)',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['terranovasecurity.com'],
        dkimSelectors: [],
        infraDomains: ['terranovasecurity.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['terranovasecurity.com'],
        txtPatterns: [],
        cnameSubdomains: ['training', 'phish'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Adquirida por Fortra; dominios de phish sim rotan.',
    },

    ninjio: {
        displayName: 'NINJIO',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['ninjio.com'],
        dkimSelectors: [],
        infraDomains: ['ninjio.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['ninjio.com'],
        txtPatterns: [],
        cnameSubdomains: ['training'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Awareness basado en vídeos; señal DNS limitada.',
    },

    curricula: {
        displayName: 'Curricula',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['curricula.com'],
        dkimSelectors: [],
        infraDomains: ['curricula.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['curricula.com'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Plataforma de awareness gamificada.',
    },

    keepnetLabs: {
        displayName: 'Keepnet Labs',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['keepnetlabs.com'],
        dkimSelectors: [],
        infraDomains: ['keepnetlabs.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['keepnetlabs.com'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'simulate'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Plataforma de phishing simulation multi-vector.',
    },

    cybeready: {
        displayName: 'CybeReady',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['cybeready.com'],
        dkimSelectors: [],
        infraDomains: ['cybeready.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['cybeready.com'],
        txtPatterns: [],
        cnameSubdomains: ['click', 'training'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Awareness autónomo basado en ML.',
    },

    lucyThrivedx: {
        displayName: 'Lucy Security (ThriveDX)',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: ['lucysecurity.com', 'thrivedx.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['lucysecurity.com'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Self-hosted o cloud; señal DNS variable.',
    },

    phishedIo: {
        displayName: 'Phished.io',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['phished.io'],
        dkimSelectors: [],
        infraDomains: ['phished.io'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['phished.io'],
        txtPatterns: [],
        cnameSubdomains: ['click', 'track'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Plataforma europea de phish sim con AI.',
    },

    sosafe: {
        displayName: 'SoSafe',
        detectableViaDns: true,
        spfIncludes: ['sosafe-awareness.com'],
        spfIps: [],
        dkimSigningDomains: ['sosafe-awareness.com', 'sosafe.de'],
        dkimSelectors: ['sosafe'],
        infraDomains: ['sosafe-awareness.com', 'sosafe.de'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['sosafe-awareness.com', 'sosafe.de'],
        txtPatterns: ['sosafe-domain-verification'],
        cnameSubdomains: ['click', 'track', 'training', 'phish'],
        weights: {
            spfInclude: 0.8,
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.9,
        },
        notes: 'Líder europeo en awareness con fuerte presencia DACH.',
    },

    metacompliance: {
        displayName: 'MetaCompliance',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['metacompliance.com'],
        dkimSelectors: [],
        infraDomains: ['metacompliance.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['metacompliance.com'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Plataforma de awareness y compliance; presencia UK/EU.',
    },

    usecure: {
        displayName: 'usecure',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: ['usecure.io'],
        dkimSelectors: [],
        infraDomains: ['usecure.io'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['usecure.io'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            infraDomain: 0.6,
            dkim: 0.8,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'MSP-focused awareness platform.',
    },

    riotMantra: {
        displayName: 'Riot / Mantra',
        detectableViaDns: true,
        spfIncludes: ['tryriot.com'],                              // yourmantra.com está en venta: ya no es de Mantra
        spfIps: [],
        dkimSigningDomains: ['tryriot.com'],
        dkimSelectors: [],
        infraDomains: ['tryriot.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['tryriot.com'],
        txtPatterns: [],
        cnameSubdomains: ['click', 'phish', 'training'],
        weights: {
            spfInclude: 0.8,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Awareness basado en Slack/Teams + phishing sim.',
    },

    arcticWolfAwareness: {
        displayName: 'Arctic Wolf Managed Security Awareness',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: ['arcticwolf.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['arcticwolf.com'],
        txtPatterns: [],
        cnameSubdomains: ['training', 'phish'],
        weights: {
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Parte de la plataforma MDR de Arctic Wolf.',
    },

    webrootAwareness: {
        displayName: 'Webroot Security Awareness Training',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: ['webroot.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['webroot.com'],
        txtPatterns: [],
        cnameSubdomains: ['training', 'phish'],
        weights: {
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Ahora parte de OpenText; detección DNS limitada.',
    },

    proofpointZenguide: {
        displayName: 'Proofpoint ZenGuide (ex-Living Security)',
        detectableViaDns: true,
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: ['livingsecurity.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['livingsecurity.com'],
        txtPatterns: [],
        cnameSubdomains: ['training', 'click'],
        weights: {
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Adquirida por Proofpoint; renombrada a ZenGuide.',
    },

    cybsafe: {
        displayName: 'CybSafe',
        detectableViaDns: true,
        spfIncludes: ['cs-mail-sender.com', 'cs-portalintranet.com'],
        spfIps: [],
        dkimSigningDomains: ['cybsafe.com', 'cs-mail-sender.com'],
        dkimSelectors: ['cybsafe'],
        infraDomains: ['cybsafe.com', 'cs-mail-sender.com', 'cs-portalintranet.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['cybsafe.com', 'cs-mail-sender.com', 'cs-portalintranet.com'],
        txtPatterns: ['cybsafe-domain-verification'],
        cnameSubdomains: ['click', 'phish', 'training'],
        weights: {
            spfInclude: 0.85,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.9,
        },
        notes: 'Plataforma de Human Risk Management y simulaciones de phishing (UK/EU).',
    },

    bullphishId: {
        displayName: 'BullPhish ID (Kaseya)',
        detectableViaDns: true,
        spfIncludes: ['bullphishid.com', 'service-noreply.info'],  // bpidtr.com no publica SPF
        spfIps: ['34.237.252.20'],
        dkimSigningDomains: ['bullphishid.com', 'bpidtr.com'],
        dkimSelectors: [],
        infraDomains: ['bullphishid.com', 'bpidtr.com', 'service-noreply.info'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['bullphishid.com', 'bpidtr.com'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            spfInclude: 0.85,
            spfIp: 0.75,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Módulo de phishing simulation y formación de Kaseya / ID Agent.',
    },

    safeTitan: {
        displayName: 'SafeTitan (TitanHQ / ex-CyberRiskAware)',
        detectableViaDns: true,
        spfIncludes: ['safetitan.com', 'cyberriskaware.com'],
        spfIps: ['204.220.164.253', '192.254.120.51', '168.245.104.162'],
        dkimSigningDomains: ['safetitan.com', 'cyberriskaware.com'],
        dkimSelectors: [],
        infraDomains: ['safetitan.com', 'cyberriskaware.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['safetitan.com', 'cyberriskaware.com'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            spfInclude: 0.85,
            spfIp: 0.75,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Plataforma de Security Awareness Training de TitanHQ (antiguo CyberRiskAware).',
    },

    cultureAi: {
        displayName: 'CultureAI',
        detectableViaDns: true,
        spfIncludes: ['cultureai.io', 'culture.ai'],
        spfIps: [],
        dkimSigningDomains: ['cultureai.io', 'culture.ai'],
        dkimSelectors: [],
        infraDomains: ['cultureai.io', 'culture.ai'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['cultureai.io', 'culture.ai'],
        txtPatterns: [],
        cnameSubdomains: ['click', 'phish', 'training'],
        weights: {
            spfInclude: 0.8,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Human Risk Management y coaching en tiempo real.',
    },

    outthink: {
        displayName: 'OutThink',
        detectableViaDns: true,
        spfIncludes: ['outthink.io'],
        spfIps: [],
        dkimSigningDomains: ['outthink.io'],
        dkimSelectors: [],
        infraDomains: ['outthink.io'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['outthink.io'],
        txtPatterns: [],
        cnameSubdomains: ['phish', 'training'],
        weights: {
            spfInclude: 0.8,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            cname: 0.9,
        },
        notes: 'Plataforma europea de Human Risk Management.',
    },

    caniphish: {
        displayName: 'CanIPhish',
        detectableViaDns: true,
        spfIncludes: ['caniphish.com'],
        spfIps: [],
        dkimSigningDomains: ['caniphish.com'],
        dkimSelectors: [],
        infraDomains: ['caniphish.com'],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: null,
        dmarcRuaHint: null,
        crtPatterns: ['caniphish.com'],
        txtPatterns: ['caniphish-verification'],
        cnameSubdomains: ['click', 'phish', 'training'],
        weights: {
            spfInclude: 0.85,
            dkim: 0.8,
            infraDomain: 0.6,
            crt: 0.4,
            txtVerify: 0.85,
            cname: 0.9,
        },
        notes: 'Simulación de phishing cloud con dominios multi-región y portales de formación.',
    },

    // -----------------------------------------------------------------------
    // MICROSOFT AST — detección heurística de baja confianza.
    // El tráfico es interno al tenant M365 pero hay señales indirectas.
    // -----------------------------------------------------------------------
    msAttackSimulation: {
        displayName: 'Microsoft Attack Simulation Training (Defender for O365)',
        detectableViaDns: true,                                    // heurístico de baja confianza
        spfIncludes: [],
        spfIps: [],
        dkimSigningDomains: [],
        dkimSelectors: [],
        infraDomains: [],
        assetDomains: [],
        relatedGatewaySpf: [],
        mxHint: 'protection.outlook.com',                          // señal indirecta: usa M365
        dmarcRuaHint: 'dmarc.microsoft.com',                       // señal indirecta: reporting nativo
        crtPatterns: [],
        txtPatterns: [],
        cnameSubdomains: [],
        weights: {
            mxHint: 0.15,          // solo indica que PODRÍAN usar AST
            dmarc: 0.1,            // reporting nativo → más engagement con M365 security
        },
        notes:
            'Detección ESPECULATIVA. El tráfico AST es interno al tenant M365 (envíos vía ' +
            'deliver@simulator.office.com o *.phishingsimulations.microsoft.com). ' +
            'Las señales indirectas solo indican que el dominio usa M365 y podría ' +
            'estar usando AST. Confianza baja por diseño.',
    },
};

// ---------------------------------------------------------------------------
// 2-3. DoH QUERIES — reutiliza la capa DNS unificada de api.js
//      (caché TTL compartida + fallback Google→Cloudflare). Evita duplicar el
//      cliente DoH y aprovecha consultas ya cacheadas por el análisis principal.
// ---------------------------------------------------------------------------
/**
 * Consulta DoH tolerante a fallos. `stats` es un colector POR EJECUCIÓN, no un contador
 * de módulo: dos análisis solapados (el usuario cambia de dominio a mitad) compartirían
 * estado y `app.js` ya tolera resultados obsoletos.
 *
 * Sin él, un fallo de DNS era indistinguible de "consultado y no hay nada": un SERVFAIL
 * se convertía en "este dominio no usa KnowBe4". Ese falso negativo es el
 * error caro, porque se toma por una respuesta.
 */
async function _doh(name, type, stats = null) {
    try {
        // `stats.dns` lleva la señal de cancelación y la prioridad de la ejecución: todo
        // lo de este detector es segundo plano.
        return await queryDNS(name, type, (stats && stats.dns) || {});
    } catch (e) {
        // Una cancelación no es "no hay nada": se propaga para que la ejecución pare.
        if (isAbortError(e)) throw e;
        if (stats) {
            stats.failed++;
            if (e.code === 'servfail') stats.servfail++;
        }
        return { Answer: [] };
    }
}

/** Colector vacío para una ejecución del detector (y sus opciones de consulta DNS). */
function _newDnsStats(dns = {}) {
    return { failed: 0, servfail: 0, dns };
}

async function _getTxt(domain, stats = null) {
    try {
        const d = await _doh(domain, 'TXT', stats);
        // extractTxtValue concatena correctamente los chunks entrecomillados que DoH
        // devuelve para TXT >255 chars (claves DKIM de 2048 bits partidas en trozos).
        return (d.Answer || []).map(a => extractTxtValue(a.data));
    } catch (e) {
        if (isAbortError(e)) throw e;
        return [];
    }
}

async function _getMxRaw(domain, stats = null) {
    try {
        const d = await _doh(domain, 'MX', stats);
        return (d.Answer || [])
            .filter(a => a.type === 15)
            .map(a => {
                const parts = a.data.trim().split(/\s+/);
                return parts[parts.length - 1].replace(/\.$/, '').toLowerCase();
            });
    } catch (e) {
        if (isAbortError(e)) throw e;
        return [];
    }
}

async function _getCname(domain, stats = null) {
    try {
        const d = await _doh(domain, 'CNAME', stats);
        return (d.Answer || [])
            .filter(a => a.type === 5)
            .map(a => a.data.trim().replace(/\.$/, '').toLowerCase());
    } catch (e) {
        if (isAbortError(e)) throw e;
        return [];
    }
}

// ---------------------------------------------------------------------------
// 4. SPF FLATTENING — RFC 7208 (límite 10 lookups)
// ---------------------------------------------------------------------------
export async function flattenSpf(domain, budget = { lookups: 10 }, seen = new Set(), stats = null) {
    const out = { includes: [], ips: [], redirects: [], permError: false, domains: [] };
    if (seen.has(domain)) return out;
    seen.add(domain);

    const txts = await _getTxt(domain, stats);
    const spf = txts.find(t => t.toLowerCase().startsWith('v=spf1'));
    if (!spf) return out;

    for (const token of spf.split(/\s+/).slice(1)) {
        const lower = token.toLowerCase();

        if (lower.startsWith('include:')) {
            const target = token.slice(8);
            out.includes.push(target);
            out.domains.push(target);
            if (--budget.lookups < 0) { out.permError = true; break; }
            const nested = await flattenSpf(target, budget, seen, stats);
            out.includes.push(...nested.includes);
            out.ips.push(...nested.ips);
            out.domains.push(...nested.domains);
            if (nested.permError) out.permError = true;

        } else if (lower.startsWith('redirect=')) {
            const target = token.slice(9);
            out.redirects.push(target);
            out.domains.push(target);
            if (--budget.lookups < 0) { out.permError = true; break; }
            const nested = await flattenSpf(target, budget, seen, stats);
            out.includes.push(...nested.includes);
            out.ips.push(...nested.ips);
            out.domains.push(...nested.domains);
            if (nested.permError) out.permError = true;

        } else if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) {
            out.ips.push(token.slice(4));
        }
    }
    return out;
}

/**
 * Mismo resultado que flattenSpf, pero a partir del árbol que ya resolvió el análisis
 * principal (getSPFLookupTree). Evita repetir la cadena SPF entera y, sobre todo, que el
 * PermError del panel de awareness se calcule con otra cuenta de lookups: flattenSpf solo
 * cuenta include/redirect, y podía decir "PermError" donde el panel SPF decía "9/10".
 */
export function spfFromTree(tree) {
    const out = { includes: [], ips: [], redirects: [], permError: false, domains: [] };
    const visit = (node) => {
        if (!node) return;
        for (const token of String(node.record || '').split(/\s+/)) {
            const lower = token.toLowerCase().replace(/^[+\-~?]/, '');
            if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) out.ips.push(lower.slice(4));
        }
        for (const child of node.children || []) {
            if (child.type === 'include' || child.type === 'redirect') {
                (child.type === 'include' ? out.includes : out.redirects).push(child.target);
                out.domains.push(child.target);
                visit(child.tree);
            }
        }
    };
    visit(tree);
    out.permError = (tree && tree.lookups > 10) || false;
    return out;
}

// ---------------------------------------------------------------------------
// 5. HELPERS DE MATCHING
// ---------------------------------------------------------------------------
function _domainMatches(haystack, needle) {
    const h = haystack.toLowerCase();
    const n = needle.toLowerCase();
    return h === n || h.endsWith('.' + n);
}

function _ipv4ToInt(ip) {
    return ip.split('.').reduce((acc, o) => (acc << 8) + (parseInt(o, 10) & 255), 0) >>> 0;
}

function _ipv4InCidr(observed, cidr) {
    const obsIp = observed.split('/')[0];
    const [base, bitsStr] = cidr.split('/');
    if (!obsIp.includes('.') || !base || !base.includes('.')) return observed === cidr;
    const bits = bitsStr ? parseInt(bitsStr, 10) : 32;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (_ipv4ToInt(obsIp) & mask) === (_ipv4ToInt(base) & mask);
}

// Expande una IPv6 (con "::") a un BigInt de 128 bits.
function _ipv6ToBigInt(ip) {
    const [head, tail] = ip.split('::');
    const h = head ? head.split(':').filter(Boolean) : [];
    const t = tail !== undefined ? (tail ? tail.split(':').filter(Boolean) : []) : [];
    if (tail === undefined && h.length !== 8) return null; // sin "::" debe tener 8 grupos
    const missing = 8 - (h.length + t.length);
    if (missing < 0) return null;
    const groups = [...h, ...Array(ip.includes('::') ? missing : 0).fill('0'), ...t];
    if (groups.length !== 8) return null;
    let acc = 0n;
    for (const g of groups) {
        const n = parseInt(g, 16);
        if (Number.isNaN(n)) return null;
        acc = (acc << 16n) + BigInt(n);
    }
    return acc;
}

function _ipv6InCidr(observed, cidr) {
    const obsIp = observed.split('/')[0];
    if (!obsIp.includes(':')) return false;
    const [base, bitsStr] = cidr.split('/');
    if (!base || !base.includes(':')) return observed === cidr;
    const bits = bitsStr ? parseInt(bitsStr, 10) : 128;
    const obs = _ipv6ToBigInt(obsIp);
    const baseInt = _ipv6ToBigInt(base);
    if (obs === null || baseInt === null) return false;
    if (bits <= 0) return true;
    const mask = (~0n << BigInt(128 - bits)) & ((1n << 128n) - 1n);
    return (obs & mask) === (baseInt & mask);
}

export function _ipInCidr(observed, cidr) {
    if (observed === cidr) return true;
    return observed.includes(':') ? _ipv6InCidr(observed, cidr) : _ipv4InCidr(observed, cidr);
}

// ---------------------------------------------------------------------------
// 6. Certificate Transparency: vive en ct.js, compartido con el resto del análisis
//    (hospedaje del correo, subdominios con correo, dominios parecidos).
// ---------------------------------------------------------------------------

// Señales INDIRECTAS: indican el gateway de correo del vendor o co-ubicación, pero
// NO confirman que el módulo de awareness esté contratado/desplegado.
//   mx_hint_* / gateway_spf / correlated_seg → es su gateway de correo, no el módulo
//   cert_transparency                        → una mención en un certificado
//   dkim_selector_weak                       → hay clave, pero no firma como el vendor
//   dmarc_rua                                → es su procesador de informes DMARC
const INDIRECT_SIGNALS = new Set([
    'mx_hint_exact', 'mx_hint_substring', 'correlated_seg', 'gateway_spf',
    'cert_transparency', 'dkim_selector_weak', 'dmarc_rua',
]);

// Techo del score cuando NO hay ninguna evidencia directa. Una sospecha sin prueba no
// puede presentarse con la misma contundencia que una detección: antes, tres señales
// indirectas (0,5 · 0,4 · 0,3) daban 1−(0,5·0,6·0,7) = 0,79 → badge "alta", con el
// aviso de "no confirmado" justo debajo contradiciéndolo. Mismo criterio que el cap de
// los SEG sin confirmar por MX en analyzer.js.
const UNCONFIRMED_SCORE_CAP = 0.4;

// ---------------------------------------------------------------------------
// 7. DETECCIÓN PRINCIPAL
// ---------------------------------------------------------------------------
/**
 * @param {string} domain - Dominio corporativo a analizar
 * @returns {Promise<AwarenessResult>}
 *
 * AwarenessResult = {
 *   domain: string,
 *   detectedVendors: VendorResult[],
 *   spfPermError: boolean,
 *   dnsFailedQueries: number,   // consultas DoH que no se pudieron resolver
 *   dnsIncomplete: boolean,     // true ⇒ "no se detectó nada" NO es concluyente
 *   unresolvedSignals: string[],
 *   notes: string[],
 * }
 *
 * VendorResult = {
 *   vendor: string,
 *   displayName: string,
 *   score: number,        // 0-1
 *   level: 'alta'|'media'|'baja'|'sin evidencia',
 *   evidence: EvidenceItem[],
 * }
 *
 * EvidenceItem = {
 *   signal: string,
 *   value: string,
 *   weight: number,
 * }
 */
export async function detectAwarenessVendors(domain, opts = {}) {
    domain = domain.trim().toLowerCase();
    const { signal } = opts;

    // --- Certificate Transparency ---
    // Se pide YA y se espera junto a las sondas DNS, no antes: es la consulta más lenta y
    // no depende de ninguna de ellas. El análisis principal suele pasarla ya en marcha
    // (`opts.ctNames`), compartida con los demás paneles que la usan.
    const crtNamesP = Promise.resolve(opts.ctNames || getCtNames(domain, { signal }))
        .catch((e) => {
            if (isAbortError(e)) throw e;
            return [];
        });

    // --- DNS ---
    const dnsStats = _newDnsStats({ signal, priority: 'low' });
    const [spf, mxHosts, rootTxts, dmarcTxts] = await Promise.all([
        opts.spfTree ? spfFromTree(opts.spfTree) : flattenSpf(domain, { lookups: 10 }, new Set(), dnsStats),
        _getMxRaw(domain, dnsStats),
        _getTxt(domain, dnsStats),
        // DMARC: extraer rua/ruf por si apuntan a infra de vendor
        _getTxt(`_dmarc.${domain}`, dnsStats)
    ]);
    const dmarcRaw = dmarcTxts.find(t => t.toLowerCase().startsWith('v=dmarc1')) || '';
    const ruaMatch = dmarcRaw.match(/rua=([^;]+)/i);
    const rufMatch = dmarcRaw.match(/ruf=([^;]+)/i);
    const dmarcRua = ruaMatch ? ruaMatch[1].split(',').map(s => s.trim()) : [];
    const dmarcRuf = rufMatch ? rufMatch[1].split(',').map(s => s.trim()) : [];
    const dmarcEndpoints = [...dmarcRua, ...dmarcRuf].join(' ').toLowerCase();

    // --- CNAME Probing ---
    // Subdominios típicos de landing/tracking de campañas de awareness, delegados
    // (CNAME) a la infraestructura del vendor. El destino del CNAME se verifica
    // después contra la infra del vendor (no basta con que el subdominio exista).
    const AWARENESS_SUBDOMAINS = [
        'click', 'clicks', 'track', 'tracking', 'link', 'links', 'go',
        'phish', 'phishtest', 'phishing', 'phishing-test', 'mail-test',
        'training', 'train', 'awareness', 'security-training', 'securityawareness',
        'learn', 'learning', 'lms', 'academy', 'simulate', 'simulation', 'sim',
        'campaign', 'campaigns', 'sat', 'cb', 'knowbe4', 'kb4', 'hoxhunt',
        'cofense', 'phishme', 'proofpoint', 'mimecast', 'email-security'
    ];
    const cnameResults = {};
    const cnameProbes = Promise.all(AWARENESS_SUBDOMAINS.map(async sub => {
        const targets = await _getCname(`${sub}.${domain}`, dnsStats);
        if (targets.length > 0) {
            cnameResults[sub] = targets;
        }
    }));

    // --- Generic DKIM selectors probing ---
    const GENERIC_AWARENESS_SELECTORS = ['s1', 's2', 'k1', 'k2', 'mail', 'default', 'phish', 'sim', 'training'];
    const genericDkimResults = {};
    const genericDkimProbes = Promise.all(GENERIC_AWARENESS_SELECTORS.map(async sel => {
        const txts = await _getTxt(`${sel}._domainkey.${domain}`, dnsStats);
        if (txts.length > 0) {
            genericDkimResults[sel] = txts;
        }
    }));

    // --- Selectores DKIM propios de cada vendor ---
    // Se consultan todos a la vez antes de puntuar. Antes se hacía dentro del bucle de
    // vendors, uno detrás de otro: 17 consultas en serie que, con la zona auditada lenta,
    // alargaban el panel varios segundos. Y las tres tandas de sondas (CNAME, DKIM
    // genéricos y de vendor) van a la vez entre sí y con los logs CT.
    const vendorSelectors = [...new Set(Object.values(AWARENESS_FINGERPRINTS)
        .filter(fp => fp.detectableViaDns)
        .flatMap(fp => fp.dkimSelectors || []))];
    const vendorDkimResults = {};
    const vendorDkimProbes = Promise.all(vendorSelectors.map(async sel => {
        vendorDkimResults[sel] = await _getTxt(`${sel}._domainkey.${domain}`, dnsStats);
    }));
    const [crtNames] = await Promise.all([crtNamesP, cnameProbes, genericDkimProbes, vendorDkimProbes]);

    // --- SCORING ---
    const detected = [];
    const unresolvedSignals = [];

    for (const [key, fp] of Object.entries(AWARENESS_FINGERPRINTS)) {
        if (!fp.detectableViaDns) continue;

        const evidence = [];
        const w = fp.weights || {};

        // 7a. SPF includes
        for (const inc of (fp.spfIncludes || [])) {
            if (spf.includes.some(x => _domainMatches(x, inc) || x === inc)) {
                evidence.push({ signal: 'spf_include', value: inc, weight: w.spfInclude ?? 0.9 });
            }
        }

        // 7b. SPF IPs / CIDRs (IPv4 e IPv6)
        for (const vip of (fp.spfIps || [])) {
            if (spf.ips.some(obs => _ipInCidr(obs, vip))) {
                evidence.push({ signal: 'spf_ip', value: vip, weight: w.spfIp ?? 0.85 });
            }
        }

        // 7c. Related gateway SPF (ej. KnowBe4 Defend)
        for (const g of (fp.relatedGatewaySpf || [])) {
            if (spf.includes.some(x => _domainMatches(x, g))) {
                evidence.push({ signal: 'gateway_spf', value: g, weight: w.gateway ?? 0.3 });
            }
        }

        // 7d. Dominios de infra en SPF includes o MX
        for (const d of [...(fp.infraDomains || []), ...(fp.assetDomains || [])]) {
            const inSpf = spf.includes.some(x => _domainMatches(x, d))
                       || spf.domains.some(x => _domainMatches(x, d));
            const inMx  = mxHosts.some(m => _domainMatches(m, d));
            if (inSpf || inMx) {
                evidence.push({
                    signal: inMx ? 'mx_infra' : 'spf_infra',
                    value: d,
                    weight: w.infraDomain ?? 0.5,
                });
            }
        }

        // 7e. MX hint — el peso lo define CADA fingerprint en w.mxHint, que codifica
        // cuánto significa su gateway/MX para ESE vendor: p. ej. el MX de Proofpoint
        // (pphosted, 0.3) o Mimecast (0.3) — gateways de seguridad reales que suelen
        // venderse o complementarse con concienciación — pesan más que el simple
        // "usa M365" de Microsoft AST (0.15). El peso es el mismo tanto si el hint
        // coincide como sufijo exacto (p. ej. "protection.outlook.com") como por
        // substring (p. ej. el token "pphosted"); ambos son igual de fiables, solo
        // difiere cómo se escribió el hint. w.mxExact / w.mxSubstring permiten override.
        if (fp.mxHint) {
            const mxBase = w.mxHint ?? 0.3;
            let mxMatched = false;
            for (const m of mxHosts) {
                if (m === fp.mxHint || m.endsWith('.' + fp.mxHint)) {
                    evidence.push({ signal: 'mx_hint_exact', value: m, weight: w.mxExact ?? mxBase });
                    mxMatched = true;
                    break;
                }
            }
            if (!mxMatched) {
                for (const m of mxHosts) {
                    if (m.includes(fp.mxHint)) {
                        evidence.push({ signal: 'mx_hint_substring', value: m, weight: w.mxSubstring ?? mxBase });
                        break;
                    }
                }
            }
        }

        // 7f. DMARC rua/ruf apuntando a infra de vendor
        if (fp.dmarcRuaHint && dmarcEndpoints.includes(fp.dmarcRuaHint)) {
            evidence.push({ signal: 'dmarc_rua', value: fp.dmarcRuaHint, weight: w.dmarc ?? 0.4 });
        }

        // 7g. DKIM: sondear SOLO selectores conocidos del diccionario.
        // Correlación estricta: el peso fuerte se reserva para cuando el registro del
        // selector REFERENCIA al vendor — bien porque está CNAME-ado a su dominio
        // firmante (setup real de safelisting: `psm._domainkey.cliente → ...knowbe4.com`),
        // bien porque el TXT lo menciona. Si el selector (con nombre del vendor) solo
        // resuelve a una clave genérica que no referencia al vendor, es un indicio débil
        // (el cliente podría tener una clave propia en ese nombre).
        for (const sel of (fp.dkimSelectors || [])) {
            try {
                const txts = vendorDkimResults[sel] || [];
                let signingMatch = false;
                let hasKey = false;
                for (const t of txts) {
                    const lt = t.toLowerCase();
                    if (lt.includes('v=dkim1') || lt.includes('p=')) hasKey = true;
                    if ((fp.dkimSigningDomains || []).some(sd => lt.includes(sd.toLowerCase()))) {
                        signingMatch = true;
                    }
                }
                if (signingMatch) {
                    evidence.push({ signal: 'dkim_selector', value: sel, weight: w.dkim ?? 0.85 });
                } else if (hasKey) {
                    evidence.push({ signal: 'dkim_selector_weak', value: sel, weight: w.dkimSelectorOnly ?? 0.5 });
                }
            } catch { /* NXDOMAIN es normal */ }
        }

        // 7h. Certificate Transparency (crt.sh)
        for (const pat of (fp.crtPatterns || [])) {
            if (crtNames.some(n => _domainMatches(n, pat))) {
                // Solo añadimos si no hay ya evidencia fuerte (para no inflar el score con señal débil)
                const alreadyStrong = evidence.some(e => e.weight >= 0.8);
                if (!alreadyStrong) {
                    evidence.push({ signal: 'cert_transparency', value: pat, weight: w.crt ?? 0.35 });
                }
            }
        }

        // 7i. CNAME Probe — cualquier subdominio del cliente cuyo CNAME apunte a infra
        // del vendor (se VERIFICA el destino, no basta con que el subdominio exista).
        const vendorCnameTargets = [
            ...(fp.infraDomains || []),
            ...(fp.assetDomains || []),
            ...(fp.dkimSigningDomains || []),
            ...(fp.crtPatterns || []),
        ];
        let cnameMatched = false;
        for (const [sub, targets] of Object.entries(cnameResults)) {
            if (cnameMatched) break;
            for (const target of targets) {
                if (vendorCnameTargets.some(vt => vt && target.includes(vt))) {
                    evidence.push({
                        signal: 'cname_probe',
                        value: `${sub} -> ${target}`,
                        weight: w.cname ?? 0.95
                    });
                    cnameMatched = true;
                    break;
                }
            }
        }

        // 7j. Generic DKIM Selectors Probe
        const GENERIC_AWARENESS_SELECTORS = ['s1', 's2', 'k1', 'k2', 'mail', 'default', 'phish', 'sim', 'training'];
        for (const sel of GENERIC_AWARENESS_SELECTORS) {
            const txts = genericDkimResults[sel];
            if (txts) {
                for (const txt of txts) {
                    const matchesDkimSig = (fp.dkimSigningDomains || []).some(dsd => txt.toLowerCase().includes(dsd.toLowerCase()));
                    const matchesInfra = (fp.infraDomains || []).some(id => txt.toLowerCase().includes(id.toLowerCase()));
                    if (matchesDkimSig || matchesInfra) {
                        evidence.push({
                            signal: 'generic_dkim_probe',
                            value: `${sel}._domainkey -> ${txt}`,
                            weight: w.dkimGeneric ?? 0.8
                        });
                        break;
                    }
                }
            }
        }

        // 7k. Cross-correlation with SEG/ICES
        let correlatedSeg = false;
        if (key === 'proofpointSat') {
            correlatedSeg = mxHosts.some(m => m.includes('pphosted.com')) || spf.includes.some(s => s.includes('proofpoint.com'));
        } else if (key === 'barracudaAwareness') {
            correlatedSeg = mxHosts.some(m => m.includes('barracuda')) || spf.includes.some(s => s.includes('barracuda'));
        } else if (key === 'mimecastAwareness') {
            correlatedSeg = mxHosts.some(m => m.includes('mimecast')) || spf.includes.some(s => s.includes('mimecast'));
        } else if (key === 'sophosPhishThreat') {
            correlatedSeg = mxHosts.some(m => m.includes('sophos')) || spf.includes.some(s => s.includes('sophos'));
        }

        if (correlatedSeg) {
            evidence.push({
                signal: 'correlated_seg',
                value: fp.displayName,
                weight: w.correlatedSeg ?? 0.3
            });
        }

        // 7l. TXT Verification Tokens (los patrones que ya figuran en spfIncludes solo se
        // buscan fuera de v=spf1 para atrapar TXT sueltos mal pegados sin contarlos dos veces)
        const nonSpfTxts = rootTxts.filter(t => !/^v=spf1(?:\s|$)/i.test(t.trim()));
        for (const pat of (fp.txtPatterns || [])) {
            const patLower = pat.toLowerCase();
            const overlapsSpf = (fp.spfIncludes || []).some(inc => inc.toLowerCase().includes(patLower));
            const pool = overlapsSpf ? nonSpfTxts : rootTxts;
            if (pool.some(t => t.toLowerCase().includes(patLower))) {
                evidence.push({ signal: 'txt_verify', value: pat, weight: w.txtVerify ?? 0.85 });
            }
        }

        // crt.sh nunca debe ser señal ÚNICA (alto riesgo de falso positivo):
        // requiere al menos una evidencia que no provenga de Certificate Transparency.
        const nonCrtEvidence = evidence.filter(e => e.signal !== 'cert_transparency');
        if (evidence.length > 0 && nonCrtEvidence.length > 0) {
            // productConfirmed: ¿hay evidencia DIRECTA del módulo de awareness, o solo
            // señales indirectas (su gateway de correo / co-ubicación)? Un MX de
            // Proofpoint/Mimecast prueba su email security gateway, no que tengan
            // contratado el módulo de concienciación.
            const productConfirmed = evidence.some(e => !INDIRECT_SIGNALS.has(e.signal));

            // Sin evidencia directa, Certificate Transparency tampoco suma: es la señal
            // con más riesgo de falso positivo y no debe inflar el porcentaje de una
            // sospecha que ya de por sí no está confirmada.
            const scoring = productConfirmed ? evidence : nonCrtEvidence;
            let score = scoring.length
                ? 1 - scoring.reduce((acc, e) => acc * (1 - e.weight), 1)
                : 0;
            if (!productConfirmed) score = Math.min(score, UNCONFIRMED_SCORE_CAP);
            const rounded = Math.round(score * 100) / 100;

            detected.push({
                vendor: key,
                displayName: fp.displayName,
                score: rounded,
                level: rounded >= 0.75 ? 'alta' : rounded >= 0.45 ? 'media' : 'baja',
                evidence,
                productConfirmed,
                notes: fp.notes || null,
            });
        }
    }

    detected.sort((a, b) => b.score - a.score);

    // Registrar señales no resueltas (vendors conocidos pero sin match)
    for (const [key, fp] of Object.entries(AWARENESS_FINGERPRINTS)) {
        if (!fp.detectableViaDns) continue;
        if (!detected.some(d => d.vendor === key)) {
            // Solo los que tienen fingerprints verificados y no matchearon
            const hasFp = (fp.spfIncludes?.length || fp.spfIps?.length || fp.dkimSelectors?.length);
            if (hasFp) unresolvedSignals.push(fp.displayName);
        }
    }

    // Se separan las DETECCIONES (hay al menos una evidencia directa: el cliente tuvo
    // que publicar algo en su propio DNS para ese vendor) de las SOSPECHAS (solo
    // señales indirectas). Mezclarlas hacía que una pista compitiera visualmente con
    // una detección real.
    const detectedVendors = detected.filter(d => d.productConfirmed);
    const indirectSignals = detected.filter(d => !d.productConfirmed);

    return {
        domain,
        detectedVendors,
        indirectSignals,
        spfPermError: spf.permError,
        // Estado del SONDEO, no del dominio: si parte de las consultas no se resolvieron,
        // "no se detectó nada" deja de ser una conclusión y pasa a ser una laguna.
        dnsFailedQueries: dnsStats.failed,
        dnsIncomplete: dnsStats.failed > 0,
        unresolvedSignals,
        notes: [
            'Microsoft Attack Simulation Training (Defender O365) y los allowlists por transport rule/Advanced Delivery NO dejan rastro DNS: no son detectables por este módulo.',
            'Para mejorar cobertura, se enriquece con Certificate Transparency (crt.sh) buscando subdominios cuyo CN/SAN apunte a infra del vendor.',
            'Solo se confirma un vendor cuando el dominio publica algo suyo en SU PROPIO DNS (include SPF, CNAME a su infraestructura, token TXT o selector DKIM del vendor). El resto de señales apuntan al gateway de correo, no al módulo de concienciación.',
            spf.permError
                ? 'SPF PermError detectado (>10 lookups): la cadena SPF no pudo resolverse completamente; algunas señales pueden estar ausentes.'
                : null,
        ].filter(Boolean),
    };
}

// ---------------------------------------------------------------------------
// 8. RELOAD EN CALIENTE DEL DICCIONARIO
//    Permite recibir un objeto externo (JSON cargado por el usuario) y fusionarlo.
// ---------------------------------------------------------------------------
// Claves que, usadas como nombre de vendor, alcanzarían Object.prototype: con
// `AWARENESS_FINGERPRINTS['__proto__']` el Object.assign de abajo contaminaría el prototipo
// de TODOS los objetos de la app desde un JSON de firmas.
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function mergeFingerprints(externalFPs) {
    if (!externalFPs || typeof externalFPs !== 'object') return;
    for (const [key, fp] of Object.entries(externalFPs)) {
        if (UNSAFE_KEYS.has(key) || !fp || typeof fp !== 'object') continue;
        if (Object.prototype.hasOwnProperty.call(AWARENESS_FINGERPRINTS, key)) {
            Object.assign(AWARENESS_FINGERPRINTS[key], fp);
        } else {
            AWARENESS_FINGERPRINTS[key] = fp;
        }
    }
}

// ---------------------------------------------------------------------------
// 9. DICCIONARIO VERSIONADO Y ACTUALIZABLE
//    Permite mantener las firmas al día sin tocar código: cargar un JSON de
//    fingerprints desde localStorage (persistente) o desde una URL remota.
// ---------------------------------------------------------------------------
export const AWARENESS_DICT_VERSION = '2026-12-01';

const CUSTOM_FP_STORAGE_KEY = 'custom_awareness_fp';

/** Fusiona en el diccionario los fingerprints personalizados guardados en localStorage. */
export function loadCustomFingerprints() {
    if (typeof localStorage === 'undefined') return null;
    try {
        const raw = localStorage.getItem(CUSTOM_FP_STORAGE_KEY);
        if (!raw) return null;
        const obj = JSON.parse(raw);
        mergeFingerprints(obj);
        return obj;
    } catch {
        return null;
    }
}

/** Persiste (y fusiona) un objeto de fingerprints personalizados en localStorage. */
export function saveCustomFingerprints(obj) {
    if (!obj || typeof obj !== 'object') return false;
    mergeFingerprints(obj);
    if (typeof localStorage === 'undefined') return true;
    try {
        let stored = {};
        const raw = localStorage.getItem(CUSTOM_FP_STORAGE_KEY);
        if (raw) stored = JSON.parse(raw);
        localStorage.setItem(CUSTOM_FP_STORAGE_KEY, JSON.stringify({ ...stored, ...obj }));
        return true;
    } catch {
        return false;
    }
}

/** Descarga un JSON de fingerprints desde una URL, lo fusiona y lo persiste. */
export async function loadFingerprintsFromUrl(url) {
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const obj = await res.json();
    saveCustomFingerprints(obj);
    return obj;
}

// Auto-carga de fingerprints personalizados al importar el módulo (no-op en Node/tests).
loadCustomFingerprints();
