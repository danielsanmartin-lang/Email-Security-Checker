// Knowledge base for identifying email services from DNS records.
// `version` / `updatedAt` permiten saber con qué diccionario se hizo un análisis
// (aparece en los informes) y detectar firmas obsoletas sin leer el diff.
// Súbelos al añadir o corregir firmas. El test de esquema (knowledge.test.js)
// valida la forma de cada entrada y la ausencia de duplicados.
export const KB_VERSION = '3.7.1';
export const KB_UPDATED_AT = '2026-12-26';

export const KB = {
    version: KB_VERSION,
    updatedAt: KB_UPDATED_AT,
    mx: [
        // Registros MX de verificación de dominio (no enrutables): RFC 2606 .invalid y
        // patrones de verificación de Microsoft 365 / Entra ID. Se reconocen aparte para
        // no disparar falsos avisos de bypass SEG, unresolved o cobertura MTA-STS.
        { pattern: 'msv1.invalid', name: 'Microsoft 365 (verificación)', type: 'verification', vendor: 'Microsoft 365' },
        { pattern: 'pamx1.hotmail.com', name: 'Microsoft 365 (verificación)', type: 'verification', vendor: 'Microsoft 365' },
        { pattern: '.invalid', name: 'Verificación DNS (.invalid)', type: 'verification', matchType: 'suffix' },
        // MX de Exchange Online con DNSSEC y DANE de entrada (<dominio>.<x>-v1.mx.microsoft).
        // Es el formato de los dominios nuevos; mail.protection.outlook.com sigue vivo pero
        // ya no recibe mejoras. Sufijo exacto: no debe casar con mx.microsoft.com.
        { pattern: '.mx.microsoft', name: 'Microsoft 365', type: 'provider', matchType: 'suffix' },
        { pattern: 'protection.outlook.com', name: 'Microsoft 365', type: 'provider' },
        { pattern: 'mail.protection.outlook.com', name: 'Microsoft 365', type: 'provider' },
        { pattern: 'mail.protection.partner.outlook.cn', name: 'Microsoft 365 (21Vianet)', type: 'provider' },
        { pattern: 'google.com', name: 'Google Workspace', type: 'provider' },
        { pattern: 'googlemail.com', name: 'Google Workspace', type: 'provider' },
        { pattern: 'pphosted.com', name: 'Proofpoint', type: 'seg' },
        { pattern: 'ppe-hosted.com', name: 'Proofpoint', type: 'seg' },
        { pattern: 'mimecast.com', name: 'Mimecast', type: 'seg' },
        { pattern: 'mimecast-offshore.com', name: 'Mimecast', type: 'seg' },
        { pattern: 'mimecast.co.za', name: 'Mimecast', type: 'seg' },
        { pattern: 'barracudanetworks.com', name: 'Barracuda', type: 'seg' },
        { pattern: 'barracuda.com', name: 'Barracuda', type: 'seg' },
        { pattern: 'fortimailcloud.com', name: 'FortiMail (Fortinet)', type: 'seg' },
        { pattern: 'fortimail.com', name: 'FortiMail (Fortinet)', type: 'seg' },
        { pattern: 'iphmx.com', name: 'Cisco Email Security (IronPort)', type: 'seg' },
        { pattern: 'ess.cisco.com', name: 'Cisco Email Security (IronPort)', type: 'seg' },
        // Cisco ESA on-premise: hostname prefix detection (e.g. esa01.company.com, ironport.company.com)
        { pattern: 'esa', name: 'Cisco Email Security (IronPort)', type: 'seg', matchType: 'hostname_prefix' },
        { pattern: 'ironport', name: 'Cisco Email Security (IronPort)', type: 'seg', matchType: 'hostname_prefix' },
        { pattern: 'trendmicro.com', name: 'Trend Micro Email Security', type: 'seg' },
        { pattern: 'in.trendmicro.com', name: 'Trend Micro Email Security', type: 'seg' },
        // Regiones de TMES fuera de .com (energetica.example → *.in.tmes.trendmicro.eu)
        { pattern: 'tmes.trendmicro.', name: 'Trend Micro Email Security', type: 'seg' },
        { pattern: 'sophos.com', name: 'Sophos Email', type: 'seg' },
        { pattern: 'fireeye.com', name: 'FireEye Email Security', type: 'seg' },
        { pattern: 'messagelabs.com', name: 'Symantec Email Security', type: 'seg' },
        { pattern: 'symanteccloud.com', name: 'Symantec Email Security', type: 'seg' },
        { pattern: 'securence.com', name: 'Securence', type: 'seg' },
        { pattern: 'spamexperts.com', name: 'SpamExperts', type: 'seg' },
        { pattern: 'hornetsecurity.com', name: 'Hornetsecurity', type: 'seg' },
        { pattern: 'antispameurope', name: 'Hornetsecurity', type: 'seg' },
        // On-premise appliance hostname prefixes
        { pattern: 'smg', name: 'Symantec Messaging Gateway (Broadcom)', type: 'seg', matchType: 'hostname_prefix' },
        { pattern: 'gwia', name: 'GroupWise Internet Agent (Micro Focus)', type: 'seg', matchType: 'hostname_prefix' },
        // Additional cloud SEG MX domains
        { pattern: 'reflexion.net', name: 'Sophos Email (Reflexion)', type: 'seg' },
        { pattern: 'proofpointessentials.com', name: 'Proofpoint Essentials', type: 'seg' },
        { pattern: 'mailcontrol.com', name: 'Forcepoint Email Security', type: 'seg' },
        { pattern: 'forcepoint.com', name: 'Forcepoint Email Security', type: 'seg' },
        { pattern: 'spamtitan.com', name: 'SpamTitan (TitanHQ)', type: 'seg' },
        { pattern: 'mailroute.net', name: 'MailRoute', type: 'seg' },
        { pattern: 'mailchannels.net', name: 'MailChannels', type: 'seg' },
        { pattern: 'zixmail.net', name: 'Zix (OpenText)', type: 'seg' },
        { pattern: 'zixmessagecenter.com', name: 'Zix (OpenText)', type: 'seg' },
        { pattern: 'libraesva.com', name: 'Libraesva', type: 'seg' },
        { pattern: 'cellopoint.com', name: 'Cellopoint', type: 'seg' },
        { pattern: 'spamhero.com', name: 'SpamHero', type: 'seg' },
        { pattern: 'cleandns.com', name: 'Cleandns (N-able)', type: 'seg' },
        { pattern: 'iberlayer.com', name: 'Iberlayer', type: 'seg' }, // Iberlayer Email Guardian (poster1i..4i.iberlayer.com)
        { pattern: 'heimdalsecurity.com', name: 'Heimdal Email Security', type: 'seg' },
        { pattern: 'retarus.com', name: 'Retarus Email Security', type: 'seg' },
        { pattern: 'vadesecure.com', name: 'Vade', type: 'seg' },
        { pattern: 'mailinblack.com', name: 'Mailinblack', type: 'seg' },
        { pattern: 'altospam.com', name: 'Altospam', type: 'seg' },
        { pattern: 'seppmail.cloud', name: 'SEPPmail', type: 'seg' },
        // ICES inline MX patterns
        { pattern: 'perception-point.io', name: 'Perception Point', type: 'ices' },
        { pattern: 'xorlab.com', name: 'xorlab', type: 'ices' },
        { pattern: 'mailprotection.checkpoint.com', name: 'Avanan (Check Point Harmony Email)', type: 'ices' },
        { pattern: 'material.security', name: 'Material Security', type: 'ices' },
        { pattern: 'defend.egress.com', name: 'Egress Defend', type: 'ices' },
        { pattern: 'mxrecord.mx', name: 'Cloudflare Email Security (Area 1)', type: 'ices' },
        { pattern: 'mxrecord.io', name: 'Cloudflare Email Security (Area 1)', type: 'ices' },
        { pattern: 'cf-emailsecurity.net', name: 'Cloudflare Email Security (Area 1)', type: 'ices' },
        // Providers
        { pattern: 'zoho.com', name: 'Zoho Mail', type: 'provider' },
        { pattern: 'zoho.eu', name: 'Zoho Mail', type: 'provider' },
        { pattern: 'zoho.in', name: 'Zoho Mail', type: 'provider' },
        { pattern: 'zoho.com.au', name: 'Zoho Mail', type: 'provider' },
        { pattern: 'yahoodns.net', name: 'Yahoo Mail', type: 'provider' },
        // Amazon SES Mail Manager: endpoints SMTP gestionados (*.mail-manager-smtp.<región>.on.aws
        // o .amazonaws.com/.eu/.cn, con posible etiqueta .fips. para criptografía FIPS 140-3).
        { pattern: 'mail-manager-smtp.', hostSuffix: ['.on.aws', '.amazonaws.com', '.amazonaws.eu', '.amazonaws.cn'], name: 'Amazon SES Mail Manager', type: 'provider' },
        { pattern: 'amazonaws.com', name: 'Amazon SES/WorkMail', type: 'provider' },
        { pattern: 'mx.cloudflare.net', name: 'Cloudflare Email Routing', type: 'provider' },
        { pattern: 'mailgun.org', name: 'Mailgun', type: 'provider' },
        { pattern: 'sendgrid.net', name: 'SendGrid (Twilio)', type: 'provider' },
        { pattern: 'postmarkapp.com', name: 'Postmark', type: 'provider' },
        { pattern: 'improvmx.com', name: 'ImprovMX', type: 'provider' },
        { pattern: 'forwardemail.net', name: 'Forward Email', type: 'provider' },
        { pattern: 'migadu.com', name: 'Migadu', type: 'provider' },
        { pattern: 'icloud.com', name: 'iCloud Mail (Apple)', type: 'provider' },
        { pattern: 'mail.me.com', name: 'iCloud Mail (Apple)', type: 'provider' },
        { pattern: 'secureserver.net', name: 'GoDaddy Email', type: 'provider' },
        { pattern: 'emailsrvr.com', name: 'Rackspace Email', type: 'provider' },
        { pattern: 'ovh.net', name: 'OVH Mail', type: 'provider' },
        { pattern: 'ovh.ca', name: 'OVH Mail', type: 'provider' },
        { pattern: 'ionos.com', name: 'IONOS Mail', type: 'provider' },
        { pattern: 'ionos.es', name: 'IONOS Mail', type: 'provider' },
        { pattern: 'ionos.de', name: 'IONOS Mail', type: 'provider' },
        { pattern: 'ionos.co.uk', name: 'IONOS Mail', type: 'provider' },
        { pattern: 'ionos.fr', name: 'IONOS Mail', type: 'provider' },
        { pattern: 'kundenserver.de', name: 'IONOS Mail', type: 'provider' },
        { pattern: 'gandi.net', name: 'Gandi Mail', type: 'provider' },
        { pattern: 'infomaniak.ch', name: 'Infomaniak', type: 'provider' },
        { pattern: 'infomaniak.com', name: 'Infomaniak', type: 'provider' },
        { pattern: 'privateemail.com', name: 'Namecheap Private Email', type: 'provider' },
        { pattern: 'registrar-servers.com', name: 'Namecheap Email Forwarding', type: 'provider' },
        { pattern: 'yandex.net', name: 'Yandex Mail', type: 'provider' },
        { pattern: 'yandex.ru', name: 'Yandex Mail', type: 'provider' },
        { pattern: 'mail.ru', name: 'Mail.ru', type: 'provider' },
        { pattern: 'proton.ch', name: 'ProtonMail', type: 'provider' },
        { pattern: 'protonmail.ch', name: 'ProtonMail', type: 'provider' },
        { pattern: 'tutanota.de', name: 'Tuta (Tutanota)', type: 'provider' },
        { pattern: 'tuta.io', name: 'Tuta (Tutanota)', type: 'provider' },
        { pattern: 'fastmail.com', name: 'FastMail', type: 'provider' },
        { pattern: 'fastmail.fm', name: 'FastMail', type: 'provider' },
        { pattern: 'mailbox.org', name: 'Mailbox.org', type: 'provider' },
        { pattern: 'mail.office365.us', name: 'Microsoft 365 GCC High', type: 'provider' },
        { pattern: 'servidoresdns.net', name: 'Arsys', type: 'provider' },
        { pattern: 'dinahosting.com', name: 'Dinahosting', type: 'provider' },
        { pattern: 'acens.net', name: 'Acens', type: 'provider' },
        { pattern: 'cdmon.com', name: 'cdmon', type: 'provider' },
        { pattern: 'nominalia.com', name: 'Nominalia', type: 'provider' },
    ],
    spf: [
        { pattern: 'spf.protection.outlook.com', name: 'Microsoft 365', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: '_spf.google.com', name: 'Google Workspace', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'amazonses.com', name: 'Amazon SES', category: 'email', cat_label: 'Proveedor Email / Transaccional' },
        { pattern: 'awsapps.com', name: 'Amazon WorkMail', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'hornetsecurity', name: 'Hornetsecurity', category: 'seg', cat_label: 'SEG' },
        { pattern: 'antispameurope', name: 'Hornetsecurity', category: 'seg', cat_label: 'SEG' },
        { pattern: 'sendgrid.net', name: 'SendGrid (Twilio)', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'mailgun.org', name: 'Mailgun', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'mandrillapp.com', name: 'Mandrill (Mailchimp)', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'postmarkapp.com', name: 'Postmark', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'sparkpostmail.com', name: 'SparkPost', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'mailjet.com', name: 'Mailjet', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'sendinblue.com', name: 'Brevo (Sendinblue)', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'brevosend.com', name: 'Brevo', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'exclaimer.net', name: 'Exclaimer', category: 'signatures', cat_label: 'Firmas Email' },
        { pattern: 'exclaimer.com', name: 'Exclaimer', category: 'signatures', cat_label: 'Firmas Email' },
        { pattern: 'codetwo.com', name: 'CodeTwo', category: 'signatures', cat_label: 'Firmas Email' },
        { pattern: 'salesforce.com', name: 'Salesforce', category: 'crm', cat_label: 'CRM' },
        { pattern: 'hubspot.com', name: 'HubSpot', category: 'crm', cat_label: 'CRM/Marketing' },
        { pattern: 'mktomail.com', name: 'Marketo (Adobe)', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'mktoweb.com', name: 'Marketo (Adobe)', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'mcsv.net', name: 'Mailchimp', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'mailchimp.com', name: 'Mailchimp', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'constantcontact.com', name: 'Constant Contact', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'campaignmonitor.com', name: 'Campaign Monitor', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'activecampaign.com', name: 'ActiveCampaign', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'klaviyo.com', name: 'Klaviyo', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'mlsend.com', name: 'MailerLite', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'mailerlite.com', name: 'MailerLite', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'zendesk.com', name: 'Zendesk', category: 'support', cat_label: 'Soporte' },
        { pattern: 'freshdesk.com', name: 'Freshdesk', category: 'support', cat_label: 'Soporte' },
        { pattern: 'intercom.io', name: 'Intercom', category: 'support', cat_label: 'Soporte' },
        { pattern: 'helpscout.net', name: 'Help Scout', category: 'support', cat_label: 'Soporte' },
        { pattern: 'zoho.com', name: 'Zoho', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'zoho.eu', name: 'Zoho', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'fortimailcloud.com', name: 'FortiMail (Fortinet)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'fortimail.com', name: 'FortiMail (Fortinet)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'pphosted.com', name: 'Proofpoint', category: 'seg', cat_label: 'SEG' },
        { pattern: 'proofpoint.com', name: 'Proofpoint', category: 'seg', cat_label: 'SEG' },
        { pattern: 'mimecast.com', name: 'Mimecast', category: 'seg', cat_label: 'SEG' },
        { pattern: 'barracuda', name: 'Barracuda', category: 'seg', cat_label: 'SEG' },
        { pattern: 'sophos.com', name: 'Sophos Email', category: 'seg', cat_label: 'SEG' },
        { pattern: 'trendmicro.com', name: 'Trend Micro Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'cisco.com', name: 'Cisco Email Security (IronPort)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'iphmx.com', name: 'Cisco Email Security (IronPort)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'mcafee.com', name: 'Trellix (McAfee)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'trellix.com', name: 'Trellix (McAfee)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'spf.proofpoint.com', name: 'Proofpoint', category: 'seg', cat_label: 'SEG' },
        { pattern: 'spf.pphosted.com', name: 'Proofpoint', category: 'seg', cat_label: 'SEG' },
        { pattern: 'ppe-hosted.com', name: 'Proofpoint Essentials', category: 'seg', cat_label: 'SEG' },
        { pattern: 'spf.proofpointessentials.com', name: 'Proofpoint Essentials', category: 'seg', cat_label: 'SEG' },
        { pattern: 'proofpointessentials.com', name: 'Proofpoint Essentials', category: 'seg', cat_label: 'SEG' },
        { pattern: '_spf.mimecast.com', name: 'Mimecast', category: 'seg', cat_label: 'SEG' },
        { pattern: 'forcepoint.com', name: 'Forcepoint Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'mailcontrol.com', name: 'Forcepoint Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'trustwave.com', name: 'Trustwave SEG', category: 'seg', cat_label: 'SEG' },
        { pattern: 'spamtitan.com', name: 'SpamTitan (TitanHQ)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'zixmail.net', name: 'Zix (OpenText)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'zixmessagecenter.com', name: 'Zix (OpenText)', category: 'seg', cat_label: 'SEG' },
        { pattern: 'mailroute.net', name: 'MailRoute', category: 'seg', cat_label: 'SEG' },
        { pattern: 'libraesva.com', name: 'Libraesva', category: 'seg', cat_label: 'SEG' },
        { pattern: 'vipre.com', name: 'VIPRE Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'iberlayer.com', name: 'Iberlayer', category: 'seg', cat_label: 'SEG' },
        { pattern: 'hornetdmarc.com', name: 'Hornetsecurity', category: 'seg', cat_label: 'SEG' },
        { pattern: 'heimdalsecurity.com', name: 'Heimdal Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'retarus.com', name: 'Retarus Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'vadesecure.com', name: 'Vade', category: 'seg', cat_label: 'SEG' },
        { pattern: 'mailinblack.com', name: 'Mailinblack', category: 'seg', cat_label: 'SEG' },
        { pattern: 'oktey.com', name: 'Altospam', category: 'seg', cat_label: 'SEG' },
        { pattern: 'seppmail.cloud', name: 'SEPPmail', category: 'seg', cat_label: 'SEG' },
        { pattern: 'avanan.net', name: 'Avanan (Check Point Harmony Email)', category: 'ices', cat_label: 'ICES' },
        { pattern: 'abnormalsecurity.com', name: 'Abnormal Security', category: 'ices', cat_label: 'ICES' },
        { pattern: 'ironscales.com', name: 'Ironscales', category: 'ices', cat_label: 'ICES' },
        { pattern: 'darktrace.com', name: 'Darktrace', category: 'ices', cat_label: 'ICES' },
        { pattern: 'tessian.com', name: 'Tessian (Proofpoint)', category: 'ices', cat_label: 'ICES' },
        // New ICES providers
        { pattern: 'perception-point.io', name: 'Perception Point', category: 'ices', cat_label: 'ICES' },
        { pattern: 'material.security', name: 'Material Security', category: 'ices', cat_label: 'ICES' },
        { pattern: 'greathorn.com', name: 'GreatHorn', category: 'ices', cat_label: 'ICES' },
        { pattern: 'xorlab.com', name: 'xorlab', category: 'ices', cat_label: 'ICES' },
        { pattern: 'inky.com', name: 'INKY', category: 'ices', cat_label: 'ICES' },
        { pattern: 'agari.com', name: 'Agari (Fortra)', category: 'ices', cat_label: 'ICES' },
        { pattern: 'area1security.com', name: 'Cloudflare Email Security (Area 1)', category: 'ices', cat_label: 'ICES' },
        { pattern: 'cofense.com', name: 'Cofense', category: 'ices', cat_label: 'ICES' },
        { pattern: 'sublime.security', name: 'Sublime Security', category: 'ices', cat_label: 'ICES' },
        { pattern: 'valimail.com', name: 'Valimail', category: 'ices', cat_label: 'ICES' },
        { pattern: 'guardiandigital.com', name: 'Guardian Digital', category: 'ices', cat_label: 'ICES' },
        { pattern: 'graphus.ai', name: 'Graphus (Kaseya)', category: 'ices', cat_label: 'ICES' },
        { pattern: 'armorblox.com', name: 'Armorblox (Cisco)', category: 'ices', cat_label: 'ICES' },
        { pattern: 'spf.us1.defend.egress.com', name: 'Egress Defend', category: 'ices', cat_label: 'ICES' },
        { pattern: 'trustifi.com', name: 'Trustifi', category: 'ices', cat_label: 'ICES' },
        // Existing non-ICES
        { pattern: 'knowbe4.com', name: 'KnowBe4', category: 'other', cat_label: 'Concienciación' },
        { pattern: '_spf.hoxhunt.com', name: 'Hoxhunt', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'sosafe-awareness.com', name: 'SoSafe', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'tryriot.com', name: 'Riot / Mantra', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'cs-mail-sender.com', name: 'CybSafe', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'bullphishid.com', name: 'BullPhish ID (Kaseya)', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'safetitan.com', name: 'SafeTitan (TitanHQ)', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'cyberriskaware.com', name: 'SafeTitan (TitanHQ)', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'cultureai.io', name: 'CultureAI', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'outthink.io', name: 'OutThink', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'caniphish.com', name: 'CanIPhish', category: 'other', cat_label: 'Concienciación' },
        { pattern: 'docusign.com', name: 'DocuSign', category: 'other', cat_label: 'Firmas Digitales' },
        { pattern: 'netsuite.com', name: 'NetSuite (Oracle)', category: 'crm', cat_label: 'ERP/CRM' },
        { pattern: 'workday.com', name: 'Workday', category: 'other', cat_label: 'RRHH' },
        { pattern: 'servicenow.com', name: 'ServiceNow', category: 'other', cat_label: 'ITSM' },
        { pattern: 'fideltour.com', name: 'Fideltour', category: 'other', cat_label: 'Turismo/CRM' },
        { pattern: 'managed-otrs.com', name: 'OTRS', category: 'support', cat_label: 'Soporte/ITSM' },
        { pattern: 'powerspf.com', name: 'PowerDMARC', category: 'other', cat_label: 'DMARC/SPF' },
        { pattern: 'dinahosting.com', name: 'Dinahosting', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'cdmon.com', name: 'cdmon', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'nominalia.com', name: 'Nominalia', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'docusign.net', name: 'DocuSign', category: 'other', cat_label: 'Firmas Digitales' },
        { pattern: 'hubspotemail.net', name: 'HubSpot', category: 'crm', cat_label: 'CRM/Marketing' },
        { pattern: 'mtasv.net', name: 'Postmark', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'smtp2go.com', name: 'SMTP2GO', category: 'transactional', cat_label: 'Transaccional' },
        { pattern: 'pardot.com', name: 'Pardot (Salesforce)', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'braze.com', name: 'Braze', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'customer.io', name: 'Customer.io', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'atlassian.net', name: 'Atlassian', category: 'other', cat_label: 'Otro / Varios' },
        { pattern: 'messagelabs.com', name: 'Symantec Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'symanteccloud.com', name: 'Symantec Email Security', category: 'seg', cat_label: 'SEG' },
        { pattern: 'mailchannels.net', name: 'MailChannels', category: 'seg', cat_label: 'SEG' },
        { pattern: '_spf.mx.cloudflare.net', name: 'Cloudflare Email Routing', category: 'email', cat_label: 'Proveedor Email' },
        { pattern: 'exacttarget.com', name: 'Salesforce Marketing Cloud', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'qualtrics.com', name: 'Qualtrics', category: 'marketing', cat_label: 'Marketing' },
        { pattern: 'stspg-customer.com', name: 'Atlassian Statuspage', category: 'other', cat_label: 'Statuspage / DevOps' },
        { pattern: 'avature.net', name: 'Avature', category: 'other', cat_label: 'RRHH' },
    ],
    // Tokens TXT de verificación de dominio.
    //
    // REGLA: un token solo lleva categoría `seg` o `ices` si el producto que verifica es
    // de seguridad de CORREO. Los tokens de identidad, colaboración o SSO van a `other`
    // aunque los publique un fabricante de seguridad: prueban que alguien dio de alta el
    // dominio en una plataforma, no por dónde pasa el correo. Saltarse esta regla es lo
    // que hacía que google.com apareciera con "Cisco Secure Email" como capa de seguridad.
    txt_verification: [
        { pattern: 'proofpoint-verification', name: 'Proofpoint', category: 'seg' },
        { pattern: 'mimecast', name: 'Mimecast', category: 'seg' },
        // Verificación de dominio de Webex Control Hub ("CI" = Common Identity, la
        // plataforma de identidad de Cisco tras Webex, Duo y Control Hub). Sirve para
        // reclamar el dominio y sus usuarios dentro de una organización de Webex, y la
        // documentación de Cisco dice que se puede BORRAR del DNS una vez verificado.
        // No dice nada del correo: google.com lo publica y su MX es suyo (smtp.google.com).
        // Un SEG de Cisco lo probaría el MX (*.iphmx.com / *.ess.cisco.com), no este token.
        { pattern: 'cisco-ci-domain-verification', name: 'Cisco Webex / Control Hub (verificación de dominio)', category: 'other', verificationOnly: true },
        { pattern: 'sophos-domain-verification', name: 'Sophos Email', category: 'seg' },
        { pattern: 'ironscales-domain-verification', name: 'Ironscales', category: 'ices' },
        { pattern: 'abnormal-security', name: 'Abnormal Security', category: 'ices' },
        { pattern: 'knowbe4-site-verification', name: 'KnowBe4', category: 'other' },
        { pattern: 'knowbe4-domain-verification', name: 'KnowBe4', category: 'other' },
        { pattern: 'wombat-verification', name: 'Proofpoint Security Awareness', category: 'other' },
        { pattern: 'cofense-domain-verification', name: 'Cofense PhishMe', category: 'other' },
        { pattern: 'hoxhunt-domain-verification', name: 'Hoxhunt', category: 'other' },
        { pattern: 'phishline-verification', name: 'Barracuda Security Awareness', category: 'other' },
        { pattern: 'barracuda-phishline', name: 'Barracuda Security Awareness', category: 'other' },
        { pattern: 'atlassian-domain-verification', name: 'Atlassian', category: 'other' },
        { pattern: 'facebook-domain-verification', name: 'Meta (Facebook)', category: 'other' },
        { pattern: 'apple-domain-verification', name: 'Apple', category: 'other' },
        { pattern: 'google-site-verification', name: 'Google', category: 'other' },
        { pattern: 'MS=ms', name: 'Microsoft 365', category: 'email' },
        { pattern: 'docusign', name: 'DocuSign', category: 'other' },
        { pattern: 'stripe-verification', name: 'Stripe', category: 'other' },
        { pattern: 'hubspot-developer-verification', name: 'HubSpot', category: 'crm' },
        { pattern: 'pardot', name: 'Pardot (Salesforce)', category: 'marketing' },
        // SpyCloud es monitorización de credenciales expuestas (darknet/ATO), no un
        // filtro de correo: no es un ICES.
        { pattern: 'spycloud-domain-verification', name: 'SpyCloud (exposición de credenciales)', category: 'other' },
        { pattern: 'canva-site-verification', name: 'Canva', category: 'other' },
        { pattern: 'duo_sso_verification', name: 'Duo Security (Cisco)', category: 'other' },
        { pattern: 'cloudflare-verify', name: 'Cloudflare', category: 'other' },
        // Colaboración y documentos (v5.4). Prefijos comprobados contra registros reales.
        // No dicen nada del correo; la sección de ataques probables los usa para saber qué
        // señuelos encajan con lo que la organización ya usa.
        { pattern: 'zoom-domain-verification', name: 'Zoom', category: 'other' },
        { pattern: 'zoom_verify_', name: 'Zoom', category: 'other' },
        { pattern: 'webexdomainverification', name: 'Cisco Webex', category: 'other' },
        { pattern: 'slack-domain-verification', name: 'Slack', category: 'other' },
        { pattern: 'adobe-sign-verification', name: 'Adobe Acrobat Sign', category: 'other' },
        { pattern: 'adobe-idp-site-verification', name: 'Adobe', category: 'other' },
        { pattern: 'dropbox-domain-verification', name: 'Dropbox', category: 'other' },
        { pattern: 'box-domain-verification', name: 'Box', category: 'other' },
        { pattern: 'notion-domain-verification', name: 'Notion', category: 'other' },
        { pattern: 'miro-verification', name: 'Miro', category: 'other' },
        { pattern: 'smartsheet-site-validation', name: 'Smartsheet', category: 'other' },
        // Additional vendor TXT verifications
        { pattern: 'barracuda-domain-verification', name: 'Barracuda', category: 'seg' },
        { pattern: 'trendmicro-domain-verification', name: 'Trend Micro Email Security', category: 'seg' },
        { pattern: 'hornetsecurity-domain-verification', name: 'Hornetsecurity', category: 'seg' },
        { pattern: 'forcepoint-domain-verification', name: 'Forcepoint Email Security', category: 'seg' },
        { pattern: 'zix-domain-verification', name: 'Zix (OpenText)', category: 'seg' },
        { pattern: 'proofpointessentials', name: 'Proofpoint Essentials', category: 'seg' },
        { pattern: 'cisco-ironport-av', name: 'Cisco Email Security (IronPort)', category: 'seg' },
        { pattern: 'spamtitan', name: 'SpamTitan (TitanHQ)', category: 'seg' },
        { pattern: 'perception-point-domain-verify', name: 'Perception Point', category: 'ices' },
        { pattern: 'abnormalsecurity-domain-verification', name: 'Abnormal Security', category: 'ices' },
        // ICES basados en API (Microsoft Graph / Google API): NO tocan MX/SPF/DKIM,
        // su único rastro DNS suele ser un token de verificación TXT. Patrones
        // heurísticos — VALIDAR contra documentación oficial del vendor.
        { pattern: 'material-domain-verification', name: 'Material Security', category: 'ices' },
        { pattern: 'sublime-domain-verification', name: 'Sublime Security', category: 'ices' },
        { pattern: 'avanan-domain-verification', name: 'Avanan (Check Point Harmony Email)', category: 'ices' },
        { pattern: 'checkpoint-domain-verification', name: 'Avanan (Check Point Harmony Email)', category: 'ices' },
        { pattern: 'tessian-verification', name: 'Tessian (Proofpoint)', category: 'ices' },
        { pattern: 'egress-domain-verification', name: 'Egress Defend', category: 'ices' },
        { pattern: 'vade-domain-verification', name: 'Vade', category: 'ices' },
        { pattern: 'darktrace-domain-verification', name: 'Darktrace', category: 'ices' },
        { pattern: 'cyren-domain-verification', name: 'Cyren (Data443)', category: 'ices' },
        // Verificaciones B2B habituales (identidad, ciberseguridad, cloud/DevOps, colaboración,
        // RRHH, ITSM y marketing): alimentan el mapa de pila tecnológica y los señuelos.
        { pattern: 'okta-verification', name: 'Okta', category: 'other', stack: 'identity_security' },
        { pattern: 'onelogin-site-verification', name: 'OneLogin', category: 'other', stack: 'identity_security' },
        { pattern: 'jumpcloud-site-verification', name: 'JumpCloud', category: 'other', stack: 'identity_security' },
        { pattern: 'auth0-domain-verification', name: 'Auth0 (Okta)', category: 'other', stack: 'identity_security' },
        { pattern: 'pingone-domain-verification', name: 'PingOne (Ping Identity)', category: 'other', stack: 'identity_security' },
        { pattern: 'cyberark-domain-verification', name: 'CyberArk', category: 'other', stack: 'identity_security' },
        { pattern: 'crowdstrike-domain-verification', name: 'CrowdStrike', category: 'other', stack: 'identity_security' },
        { pattern: 'wiz-domain-verification', name: 'Wiz', category: 'other', stack: 'identity_security' },
        { pattern: 'snyk-verification', name: 'Snyk', category: 'other', stack: 'identity_security' },
        { pattern: 'sentinelone-domain-verification', name: 'SentinelOne', category: 'other', stack: 'identity_security' },
        { pattern: 'mandiant-domain-verification', name: 'Mandiant', category: 'other', stack: 'identity_security' },
        { pattern: 'paloaltonetworks-site-verification', name: 'Palo Alto Networks', category: 'other', stack: 'identity_security' },
        { pattern: '1password-site-verification', name: '1Password', category: 'other', stack: 'identity_security' },
        { pattern: 'bitwarden-domain-verification', name: 'Bitwarden', category: 'other', stack: 'identity_security' },
        { pattern: 'have-i-been-pwned-verification', name: 'Have I Been Pwned', category: 'other', stack: 'identity_security' },
        { pattern: 'bugcrowd-verification', name: 'Bugcrowd', category: 'other', stack: 'identity_security' },
        { pattern: 'hackerone-verification', name: 'HackerOne', category: 'other', stack: 'identity_security' },
        { pattern: 'h1-domain-verification', name: 'HackerOne', category: 'other', stack: 'identity_security' },
        { pattern: 'onetrust-domain-verification', name: 'OneTrust', category: 'other', stack: 'identity_security' },
        { pattern: 'vanta-domain-verification', name: 'Vanta', category: 'other', stack: 'identity_security' },
        { pattern: 'drata-domain-verification', name: 'Drata', category: 'other', stack: 'identity_security' },
        { pattern: 'sosafe-domain-verification', name: 'SoSafe', category: 'other', stack: 'email_security' },
        { pattern: 'psm.knowbe4.com', name: 'KnowBe4', category: 'other', stack: 'email_security' },
        { pattern: 'github-domain-verification', name: 'GitHub', category: 'other', stack: 'cloud_infra' },
        { pattern: 'gitlab-domain-verification', name: 'GitLab', category: 'other', stack: 'cloud_infra' },
        { pattern: 'gitlab-pages-verification-code', name: 'GitLab', category: 'other', stack: 'cloud_infra' },
        { pattern: 'cursor-domain-verification', name: 'Cursor', category: 'other', stack: 'cloud_infra' },
        { pattern: 'datadog-domain-verification', name: 'Datadog', category: 'other', stack: 'cloud_infra' },
        { pattern: 'postman-domain-verification', name: 'Postman', category: 'other', stack: 'cloud_infra' },
        { pattern: 'docker-verification', name: 'Docker', category: 'other', stack: 'cloud_infra' },
        { pattern: 'openai-domain-verification', name: 'OpenAI', category: 'other', stack: 'cloud_infra' },
        { pattern: 'anthropic-domain-verification', name: 'Anthropic', category: 'other', stack: 'cloud_infra' },
        { pattern: 'vercel-domain-verification', name: 'Vercel', category: 'other', stack: 'cloud_infra' },
        { pattern: 'netlify-verification', name: 'Netlify', category: 'other', stack: 'cloud_infra' },
        { pattern: 'fastly-domain-delegation', name: 'Fastly', category: 'other', stack: 'cloud_infra' },
        { pattern: 'heroku-domain-verification', name: 'Heroku', category: 'other', stack: 'cloud_infra' },
        { pattern: 'aws-domain-verification', name: 'Amazon AWS', category: 'other', stack: 'cloud_infra' },
        { pattern: 'gcp-domain-verification', name: 'Google Cloud', category: 'other', stack: 'cloud_infra' },
        { pattern: 'twilio-domain-verification', name: 'Twilio', category: 'other', stack: 'cloud_infra' },
        { pattern: 'sentry-domain-verification', name: 'Sentry', category: 'other', stack: 'cloud_infra' },
        { pattern: 'newrelic-domain-verification', name: 'New Relic', category: 'other', stack: 'cloud_infra' },
        { pattern: 'pagerduty-domain-verification', name: 'PagerDuty', category: 'other', stack: 'cloud_infra' },
        { pattern: 'sonarqube-domain-verification', name: 'Sonar', category: 'other', stack: 'cloud_infra' },
        { pattern: 'figma-domain-verification', name: 'Figma', category: 'other', stack: 'collaboration' },
        { pattern: 'linear-domain-verification', name: 'Linear', category: 'other', stack: 'collaboration' },
        { pattern: 'asana-domain-verification', name: 'Asana', category: 'other', stack: 'collaboration' },
        { pattern: 'monday-domain-verification', name: 'monday.com', category: 'other', stack: 'collaboration' },
        { pattern: 'airtable-verification', name: 'Airtable', category: 'other', stack: 'collaboration' },
        { pattern: 'calendly-domain-verification', name: 'Calendly', category: 'other', stack: 'collaboration' },
        { pattern: 'lucid-verification', name: 'Lucid', category: 'other', stack: 'collaboration' },
        { pattern: 'atlassian-sending-domain-verification', name: 'Atlassian', category: 'other', stack: 'collaboration' },
        { pattern: 'workday-domain-verification', name: 'Workday', category: 'other', stack: 'crm_marketing' },
        { pattern: 'intacct-esk', name: 'Sage Intacct', category: 'crm', stack: 'crm_marketing' },
        { pattern: 'servicenow-domain-verification', name: 'ServiceNow', category: 'support', stack: 'crm_marketing' },
        { pattern: 'zendeskverification', name: 'Zendesk', category: 'support', stack: 'crm_marketing' },
        { pattern: 'freshworks-domain-verification', name: 'Freshworks', category: 'support', stack: 'crm_marketing' },
        { pattern: 'intercom-domain-verification', name: 'Intercom', category: 'support', stack: 'crm_marketing' },
        { pattern: 'brevo-code', name: 'Brevo', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'klaviyo-site-verification', name: 'Klaviyo', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'mailchimp-domain-verification', name: 'Mailchimp', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'braze-domain-verification', name: 'Braze', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'marketo-domain-verification', name: 'Marketo (Adobe)', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'salesforce-domain-verification', name: 'Salesforce', category: 'crm', stack: 'crm_marketing' },
        { pattern: 'hubspot-domain-verification', name: 'HubSpot', category: 'crm', stack: 'crm_marketing' },
        { pattern: 'amazonses:', name: 'Amazon SES', category: 'email', stack: 'email_platform' },
        { pattern: 'zoho-verification', name: 'Zoho', category: 'email', stack: 'email_platform' },
        { pattern: 'ms-domain-verification', name: 'Microsoft 365', category: 'email', stack: 'email_platform' },
        { pattern: 'mongodb-site-verification', name: 'MongoDB', category: 'other', stack: 'cloud_infra' },
        { pattern: 'infoblox-domain-mastery', name: 'Infoblox', category: 'other', stack: 'identity_security' },
        { pattern: 'status-page-domain-verification', name: 'Atlassian Statuspage', category: 'other', stack: 'cloud_infra' },
        { pattern: 'd365mktkey=', name: 'Microsoft Dynamics 365', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'sfmc-', name: 'Salesforce Marketing Cloud', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'jamf-site-verification', name: 'Jamf', category: 'other', stack: 'identity_security' },
        { pattern: 'teamviewer-sso-verification', name: 'TeamViewer', category: 'other', stack: 'collaboration' },
        { pattern: 'cloudflare_dashboard_sso', name: 'Cloudflare', category: 'other', stack: 'cloud_infra' },
        { pattern: 'hcp-domain-verification', name: 'HashiCorp', category: 'other', stack: 'cloud_infra' },
        { pattern: 'vmware-cloud-verification', name: 'VMware Cloud', category: 'other', stack: 'cloud_infra' },
        { pattern: 'autodesk-domain-verification', name: 'Autodesk', category: 'other', stack: 'collaboration' },
        { pattern: 'segment-site-verification', name: 'Twilio Segment', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'pendo-domain-verification', name: 'Pendo', category: 'marketing', stack: 'crm_marketing' },
        { pattern: 'logmein-verification-code', name: 'GoTo (LogMeIn)', category: 'other', stack: 'collaboration' },
    ],
    // Proveedores de identidad (IdP), reconocidos por la URL a la que se delega el inicio
    // de sesión: la que da Microsoft para un dominio federado o la que el propio dominio
    // publica en DNS (DirectFedAuthUrl, zoomadn). `hosts` casa por sufijo de nombre;
    // `paths`, por la ruta, para los que se instalan en un servidor propio (AD FS,
    // PingFederate…) y no tienen un dominio reconocible. `tenantFromHost` dice que la
    // primera etiqueta del nombre es la organización dentro del servicio (adobe.okta.com).
    identity_providers: [
        { id: 'okta', name: 'Okta', hosts: ['okta.com', 'oktapreview.com', 'okta-emea.com', 'okta-gov.com'], tenantFromHost: true },
        { id: 'duo', name: 'Duo (Cisco)', hosts: ['duosecurity.com'] },
        { id: 'onelogin', name: 'OneLogin', hosts: ['onelogin.com'], tenantFromHost: true },
        { id: 'pingone', name: 'PingOne (Ping Identity)', hosts: ['pingone.com', 'pingone.eu', 'pingone.asia', 'pingone.ca', 'pingidentity.com'] },
        { id: 'jumpcloud', name: 'JumpCloud', hosts: ['jumpcloud.com'] },
        { id: 'auth0', name: 'Auth0 (Okta)', hosts: ['auth0.com'], tenantFromHost: true },
        { id: 'cyberark', name: 'CyberArk Identity', hosts: ['cyberark.cloud', 'idaptive.app', 'my.idaptive.app'] },
        { id: 'google', name: 'Google', hosts: ['accounts.google.com'] },
        { id: 'cloudflare_access', name: 'Cloudflare Access', hosts: ['cloudflareaccess.com'], tenantFromHost: true },
        { id: 'workspace_one', name: 'Workspace ONE Access', hosts: ['vmwareidentity.com', 'workspaceoneaccess.com', 'vidmpreview.com'] },
        { id: 'ibm_verify', name: 'IBM Security Verify', hosts: ['verify.ibm.com', 'ice.ibmcloud.com'] },
        { id: 'secureauth', name: 'SecureAuth', hosts: ['secureauth.com'] },
        { id: 'entra', name: 'Microsoft Entra ID', hosts: ['login.microsoftonline.com', 'sts.windows.net'] },
        // Servidores propios: se reconocen por la ruta estándar del producto.
        { id: 'adfs', name: 'AD FS (Microsoft)', paths: ['^/adfs/'], selfHosted: true },
        { id: 'pingfederate', name: 'PingFederate', paths: ['^/idp/(?:[^/]+/)?prp\\.wsf', '^/idp/SSO\\.saml2', '^/idp/startSSO\\.ping'], selfHosted: true },
        { id: 'shibboleth', name: 'Shibboleth', paths: ['^/idp/profile/'], selfHosted: true },
        { id: 'netiq', name: 'NetIQ Access Manager', paths: ['^/nidp/'], selfHosted: true },
        { id: 'forgerock', name: 'ForgeRock / PingAM', paths: ['^/(?:openam|am)/'], selfHosted: true },
        { id: 'keycloak', name: 'Keycloak', paths: ['^/(?:auth/)?realms/[^/]+/protocol/'], selfHosted: true },
    ],
    // NS patterns to identify DNS providers (some imply email security services)
    ns_providers: [
        { pattern: 'cloudflare.com', name: 'Cloudflare', hint: 'Cloudflare Email Security (Area 1)' },
        { pattern: 'foundationdns.', name: 'Cloudflare', hint: 'Cloudflare Email Security (Area 1)' },
        { pattern: 'awsdns', name: 'Amazon Route 53', hint: null },
        { pattern: 'google.com', name: 'Google Cloud DNS', hint: null },
        { pattern: 'googledomains.com', name: 'Google Cloud DNS', hint: null },
        { pattern: 'azure-dns.com', name: 'Azure DNS', hint: null },
        { pattern: 'azure-dns.net', name: 'Azure DNS', hint: null },
        { pattern: 'azure-dns.org', name: 'Azure DNS', hint: null },
        { pattern: 'azure-dns.info', name: 'Azure DNS', hint: null },
        { pattern: 'domaincontrol.com', name: 'GoDaddy DNS', hint: null },
        { pattern: 'akam.net', name: 'Akamai Edge DNS', hint: null },
        { pattern: 'nsone.net', name: 'IBM NS1 Connect', hint: null },
        { pattern: 'f5cloudservices.com', name: 'F5 Distributed Cloud DNS', hint: null },
        { pattern: 'ultradns.', name: 'Vercara UltraDNS', hint: null },
        { pattern: 'cscdns.', name: 'CSC Global DNS', hint: null },
    ],
    // Additional DKIM selectors specific to ICES/SEG vendors
    ices_dkim_selectors: [
        'pp1', 'pphosted',           // Proofpoint
        'mimecast20190707',           // Mimecast (typical year-based)
        'mimecast20210101',
        'mimecast20230101',
        'mimecast-key1',               // Mimecast alternative
        'avanan',                      // Avanan
        'proofpoint',                  // Proofpoint re-signing
        'everbridge',                  // Everbridge
        'barracuda',                   // Barracuda
        'esa01', 'esa02', 'esa03',    // Cisco ESA on-premise
        'ironport',                    // Cisco IronPort
        'selector1', 'selector2',      // Microsoft 365
        'google', '20161025',          // Google Workspace
        'smg1', 'smg2',               // Symantec Messaging Gateway
        'cofense',                    // Cofense
        'hoxhunt',                    // Hoxhunt
        'phishline',                  // Barracuda Phishline
        'kb4', 'ksat', 'psm', 'psm2', // KnowBe4
    ],
    // Mapa selector DKIM -> vendor de seguridad (SEG/ICES). Permite detectar la capa
    // de seguridad por la firma DKIM incluso cuando el MX es el del proveedor
    // (Microsoft/Google) y el gateway opera en modo API o re-firmando saliente.
    // NOTA: selectores genéricos (selector1, google, s1...) se excluyen a propósito
    // para evitar falsos positivos; solo selectores razonablemente específicos.
    // Revisar contra documentación oficial del vendor (pueden cambiar).
    dkim_security_selectors: [
        { selector: 'pphosted', name: 'Proofpoint', category: 'seg' },
        { selector: 'pps', name: 'Proofpoint', category: 'seg' },
        { selector: 'pp1', name: 'Proofpoint', category: 'seg' },
        { selector: 'mimecast', name: 'Mimecast', category: 'seg' },
        { selector: 'mimecast20190707', name: 'Mimecast', category: 'seg' },
        { selector: 'mimecast20210101', name: 'Mimecast', category: 'seg' },
        { selector: 'mimecast20230101', name: 'Mimecast', category: 'seg' },
        { selector: 'barracuda', name: 'Barracuda', category: 'seg' },
        { selector: 'fortimail', name: 'FortiMail (Fortinet)', category: 'seg' },
        { selector: 'ironport', name: 'Cisco Email Security (IronPort)', category: 'seg' },
        { selector: 'hornetsecurity', name: 'Hornetsecurity', category: 'seg' },
        { selector: 'avanan', name: 'Avanan (Check Point Harmony Email)', category: 'ices' },
        { selector: 'checkpoint', name: 'Avanan (Check Point Harmony Email)', category: 'ices' },
        { selector: 'abnormal', name: 'Abnormal Security', category: 'ices' },
        { selector: 'sublime', name: 'Sublime Security', category: 'ices' },
        { selector: 'material', name: 'Material Security', category: 'ices' },
    ],
    // Pesos por tipo de señal para la detección ponderada de capas de seguridad.
    // Score combinado por vendor = 1 - Π(1 - peso_i) (noisy-OR).
    seg_signal_weights: {
        mx: 0.9,          // el correo entrante pasa por el gateway: señal fuerte
        mta_sts: 0.8,     // hostname listado en la política MTA-STS
        txt: 0.7,         // token de verificación TXT del vendor
        spf: 0.6,         // include de primer nivel en SPF
        spf_nested: 0.5,  // include anidado en la cadena SPF
        dkim: 0.6         // selector DKIM del vendor presente
    },
    // TLS-RPT reporter identification
    tlsrpt_reporters: [
        { pattern: 'google.com', name: 'Google' },
        { pattern: 'microsoft.com', name: 'Microsoft' },
        { pattern: 'proofpoint.com', name: 'Proofpoint' },
        { pattern: 'mimecast.com', name: 'Mimecast' },
        { pattern: 'agari.com', name: 'Agari' },
        { pattern: 'cloudflare.com', name: 'Cloudflare' },
        { pattern: 'valimail.com', name: 'Valimail' },
        { pattern: 'mailhardener.com', name: 'Mail Hardener' },
        { pattern: 'dmarcian.com', name: 'Dmarcian' },
        { pattern: 'easydmarc.com', name: 'EasyDMARC' },
        { pattern: 'ondmarc.com', name: 'Red Sift OnDMARC' },
        { pattern: 'powerdmarc.com', name: 'PowerDMARC' },
        { pattern: 'uriports.com', name: 'URIports' },
        { pattern: 'dmarc-reports.cloudflare.net', name: 'Cloudflare' },
        { pattern: 'vali.email', name: 'Valimail' },
        { pattern: 'dmarcanalyzer.com', name: 'Mimecast (DMARC Analyzer)' },
        { pattern: 'sendmarc.com', name: 'Sendmarc' },
        { pattern: 'dmarcly.com', name: 'DMARCly' },
        { pattern: 'dmp.cisco.com', name: 'Cisco Domain Protection' },
    ],
    dmarc_reporters: [
        { pattern: 'agari.com', name: 'Agari' },
        { pattern: 'dmarcian.com', name: 'Dmarcian' },
        { pattern: 'valimail.com', name: 'Valimail' },
        { pattern: 'easydmarc.com', name: 'EasyDMARC' },
        { pattern: 'postmarkapp.com', name: 'Postmark' },
        { pattern: 'ondmarc.com', name: 'Red Sift OnDMARC' },
        { pattern: 'dmarc.microsoft.com', name: 'Microsoft' },
        { pattern: 'google.com', name: 'Google' },
        { pattern: 'proofpoint.com', name: 'Proofpoint' },
        { pattern: 'mimecast.com', name: 'Mimecast' },
        { pattern: 'powerdmarc.com', name: 'PowerDMARC' },
        { pattern: 'uriports.com', name: 'URIports' },
        { pattern: 'iberlayer.com', name: 'Iberlayer' },
        { pattern: 'hornetdmarc.com', name: 'Hornetsecurity' },
        { pattern: 'dmarc-dns.com', name: 'PowerDMARC' },
        { pattern: 'dmarc-reports.cloudflare.net', name: 'Cloudflare' },
        { pattern: 'dmarcly.com', name: 'DMARCly' },
        { pattern: 'sendmarc.com', name: 'Sendmarc' },
        { pattern: 'dmarcanalyzer.com', name: 'Mimecast (DMARC Analyzer)' },
        { pattern: 'dmarcadvisor.com', name: 'DMARC Advisor' },
        { pattern: 'skysnag.com', name: 'Skysnag' },
        { pattern: 'fraudmarc.com', name: 'Fraudmarc' },
        { pattern: 'mimecastreport.com', name: 'Mimecast' },
        { pattern: 'valimail.net', name: 'Valimail' },
        { pattern: 'vali.email', name: 'Valimail' },
        { pattern: 'agari-dmarc.com', name: 'Agari' },
        { pattern: 'tmes.trendmicro.', name: 'Trend Micro' },
        { pattern: 'trendmicro.com', name: 'Trend Micro' },
        { pattern: 'dmp.cisco.com', name: 'Cisco Domain Protection' },
    ],
    // ---------------------------------------------------------------------
    // Hospedaje del correo: ¿los buzones están en la nube o en un servidor propio?
    //
    // El MX responde a "quién FILTRA el correo entrante", que es una pregunta
    // distinta de "dónde VIVEN los buzones". Cuando un SEG va delante (Proofpoint,
    // Mimecast, Hornetsecurity…), el MX tapa por completo lo que hay detrás. Estas
    // listas alimentan el segundo eje, el de la plataforma de buzón.
    // ---------------------------------------------------------------------

    // ASN de hiperescalares y proveedores de correo en la nube. Una IP aquí NO es
    // infraestructura propia del dominio auditado.
    cloud_asns: [
        { asn: '8075', name: 'Microsoft', kind: 'cloud' },
        { asn: '8068', name: 'Microsoft', kind: 'cloud' },
        { asn: '8069', name: 'Microsoft', kind: 'cloud' },
        { asn: '12076', name: 'Microsoft (Azure)', kind: 'cloud' },
        { asn: '15169', name: 'Google', kind: 'cloud' },
        { asn: '19527', name: 'Google', kind: 'cloud' },
        { asn: '396982', name: 'Google Cloud', kind: 'cloud' },
        { asn: '16509', name: 'Amazon AWS', kind: 'cloud' },
        { asn: '14618', name: 'Amazon AWS', kind: 'cloud' },
        { asn: '7224', name: 'Amazon AWS', kind: 'cloud' },
        { asn: '2635', name: 'Automattic', kind: 'cloud' },
        { asn: '6185', name: 'Apple', kind: 'cloud' },
        { asn: '714', name: 'Apple', kind: 'cloud' },
        { asn: '2818', name: 'Zoho', kind: 'cloud' },
        { asn: '58182', name: 'Zoho', kind: 'cloud' },
    ],
    // CDN y proxies inversos. Una IP aquí NO dice NADA sobre dónde está el servidor
    // real: la señal se descarta como no concluyente, nunca se lee como on-premise.
    cdn_asns: [
        { asn: '13335', name: 'Cloudflare', kind: 'cdn' },
        { asn: '209242', name: 'Cloudflare', kind: 'cdn' },
        { asn: '20940', name: 'Akamai', kind: 'cdn' },
        { asn: '16625', name: 'Akamai', kind: 'cdn' },
        { asn: '32787', name: 'Akamai', kind: 'cdn' },
        { asn: '54113', name: 'Fastly', kind: 'cdn' },
        { asn: '22822', name: 'Edgio (Limelight)', kind: 'cdn' },
        { asn: '15133', name: 'Edgecast', kind: 'cdn' },
    ],
    // Hosters y proveedores de alojamiento compartido. Correo gestionado por un
    // tercero que no es hiperescalar: ni nube propiamente dicha, ni servidor propio.
    hoster_asns: [
        { asn: '16276', name: 'OVH', kind: 'hoster' },
        { asn: '35540', name: 'OVH', kind: 'hoster' },
        { asn: '8560', name: 'IONOS (1&1)', kind: 'hoster' },
        { asn: '8972', name: 'IONOS (1&1)', kind: 'hoster' },
        { asn: '24940', name: 'Hetzner', kind: 'hoster' },
        { asn: '20773', name: 'Hostcentric (Host Europe)', kind: 'hoster' },
        { asn: '26496', name: 'GoDaddy', kind: 'hoster' },
        { asn: '398101', name: 'GoDaddy', kind: 'hoster' },
        { asn: '30083', name: 'Newfold (Web.com)', kind: 'hoster' },
        { asn: '32475', name: 'SingleHop', kind: 'hoster' },
        { asn: '12772', name: 'Arsys', kind: 'hoster' },
        { asn: '15879', name: 'Nerim / Dinahosting', kind: 'hoster' },
        { asn: '197595', name: 'Dinahosting', kind: 'hoster' },
        { asn: '14061', name: 'DigitalOcean', kind: 'hoster' },
        { asn: '63949', name: 'Akamai (Linode)', kind: 'hoster' },
        { asn: '20473', name: 'Vultr (Choopa)', kind: 'hoster' },
    ],
    // Destinos de CNAME que identifican la PLATAFORMA DE BUZÓN.
    //   source 'autodiscover' → el CNAME de autodiscover.<dominio>
    //   source 'dkim'         → el CNAME de selectorN._domainkey.<dominio>, que en
    //                           M365 apunta al tenant (…onmicrosoft.com) y por tanto
    //                           demuestra que existe un tenant, no dónde está el buzón.
    mailbox_platform_cnames: [
        { pattern: 'autodiscover.outlook.com', platform: 'm365', source: 'autodiscover' },
        { pattern: 'autodiscover.office365.us', platform: 'm365', source: 'autodiscover' },
        { pattern: 'onmicrosoft.com', platform: 'm365', source: 'dkim' },
        { pattern: 'dkim.mail.microsoft', platform: 'm365', source: 'dkim' },
    ],
    // Primeras etiquetas de hostname que delatan un servidor de correo propio cuando
    // aparecen en Certificate Transparency. Señal DÉBIL y nunca única: un certificado
    // solo prueba que el nombre existió, no que el servicio esté activo hoy.
    onprem_ct_hostnames: [
        'owa', 'exchange', 'webmail', 'correo', 'zimbra', 'mdaemon', 'kerio', 'axigen', 'zarafa'
    ],
    // Patrones de PTR típicos de una línea de cliente de ISP (fibra/ADSL con IP fija).
    // Un MX detrás de uno de estos casi siempre es un servidor en las oficinas.
    isp_ptr_patterns: [
        'customer.static', 'static.customer', 'dynamic', 'dsl.', 'adsl', 'pool.',
        'cable.', 'fibertel', 'dyn.', '.rev.', 'business.static'
    ],
    // Pesos de las señales de hospedaje. Mismo esquema noisy-OR que seg_signal_weights.
    // Los pesos por DEBAJO del umbral de afirmación (0.55) están así a propósito: son
    // señales que nunca deben decidir solas. Ver mailHosting.js para el porqué de cada una.
    mail_hosting_weights: {
        autodiscover_cloud: 0.9,     // autodiscover → autodiscover.outlook.com
        autodiscover_own_asn: 0.9,   // la IP de autodiscover está en un ASN de la propia empresa
        autodiscover_own_domain: 0.85, // el CNAME de autodiscover apunta al propio dominio
        dkim_tenant_m365: 0.85,      // selectorN._domainkey → tenant .onmicrosoft.com
        dkim_google: 0.8,            // google._domainkey presente (Google Workspace detrás de SEG)
        mx_cloud: 0.8,               // el MX es de un proveedor cloud conocido
        autodiscover_own_ptr: 0.75,  // el PTR de la IP de autodiscover cae en el propio dominio
        mx_self_own_asn: 0.7,        // MX del propio dominio Y en un ASN que no es de nadie conocido
        autodiscover_cloud_asn: 0.5, // la IP de autodiscover está en un ASN de hiperescalar
        dane: 0.5,                   // TLSA en un MX propio: MTA autogestionado (M365 publica TLSA en *.mx.microsoft)
        mx_self: 0.45,               // la raíz del MX coincide con la del dominio auditado
        ptr_isp_static: 0.4,         // el PTR parece una línea de cliente de ISP
        ct_onprem_host: 0.35,        // owa./webmail./zimbra. en Certificate Transparency
        entra_tenant: 0.3            // el dominio está verificado en un tenant de Microsoft Entra
    },
    categoryColors: {
        email: '#6366f1', seg: '#a855f7', ices: '#8b5cf6',
        marketing: '#f59e0b', transactional: '#06b6d4', crm: '#10b981',
        signatures: '#f43f5e', support: '#fb923c', other: '#64748b',
        unknown: '#9ca3af'
    },
    // Listas RBL/DNSBL consultadas vía DoH. Revisar vigencia periódicamente.
    // NOTA: dnsbl.sorbs.net se retiró (SORBS cerró en 2024) y b.barracudacentral.org también:
    // no está claro que sus condiciones permitan consultarla sin registrarse.
    rbl_lists: [
        'bl.spamcop.net',
        'dnsbl.dronebl.org'
    ]
};

// Cargar entradas personalizadas guardadas por el usuario
// (localStorage no existe fuera del navegador, p. ej. en tests con Node)
if (typeof localStorage !== 'undefined') {
    // Las entradas propias van DELANTE de las de serie en KB.mx: el diccionario se
    // recorre en orden y gana la primera coincidencia, así que una firma añadida por
    // el usuario debe poder afinar (no quedar tapada por) un patrón genérico.
    for (const list of ['spf', 'mx']) {
        try {
            const customKB = localStorage.getItem(`custom_kb_${list}`);
            if (!customKB) continue;
            const entries = JSON.parse(customKB);
            if (!Array.isArray(entries)) continue;
            if (list === 'mx') KB.mx.unshift(...entries);
            else KB.spf.push(...entries);
        } catch (e) {
            console.error('Error loading custom KB (%s) from localStorage', list, e);
        }
    }
}
