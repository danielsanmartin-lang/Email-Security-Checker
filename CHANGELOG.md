# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es/1.1.0/)
y [Versionado Semántico](https://semver.org/lang/es/).

## [5.9.0] - 2026-12-26

Inteligencia comercial más rica antes de hablar con un cliente: mapa consolidado de pila
tecnológica, contexto RDAP del propio dominio, herramientas de gestión DMARC destacadas,
soporte de MX especiales (Amazon SES Mail Manager FIPS y registros de verificación), Plan de
remediación opcional (desactivado por defecto) y base de conocimiento `KB 3.7.1` validada en vivo
contra 14 dominios reales.

### Añadido

- **Panel consolidado de Pila tecnológica (Tech Stack)** (`js/techStack.js`,
  `js/ui/techStackPanel.js`): agrupa y deduplica los proveedores detectados en 6 áreas de negocio
  (*Seguridad de correo*, *Plataforma de correo*, *Identidad y seguridad*, *Colaboración*,
  *CRM / Marketing* y *Cloud / Infraestructura*) con sus señales de origen (`mx`, `mx_verify`,
  `mailbox`, `spf`, `txt`, `seg`, `ices`, `dmarc_rua`, `tls_rpt`, `awareness`, `sso`, `dns_idp`,
  `ns`). Incluido al final de la vista y en las exportaciones HTML/PDF/Word/Docs, Markdown y JSON.
- **Contexto RDAP del dominio auditado** (`js/rdap.js`, `#result-domain-meta`): registrador,
  insignia de registrador corporativo de protección de marca (MarkMonitor, CSC, Com Laude,
  SafeNames, Ascio…), año/antigüedad de registro y fecha de caducidad. Incluido en los informes
  exportados y documentado en la nota de privacidad.
- **Herramientas de gestión DMARC destacadas** (`detectDmarcTools`, `#summary-dmarc-tool`):
  identifica y resalta gestores DMARC (Valimail, Dmarcian, Red Sift OnDMARC, EasyDMARC,
  PowerDMARC, Cisco Domain Protection, Trend Micro, Cloudflare, etc.) en el resumen y en los
  informes exportados.
- **Soporte de MX especiales** (`KB.mx`, `js/ui/mxPanel.js`):
  - **Amazon SES Mail Manager** (`*.mail-manager-smtp.*` en `.on.aws`, `.amazonaws.com`, `.eu`,
    `.cn`) con insignia visual **`FIPS`** cuando incluye `.fips.`.
  - **MX de verificación no enrutables** (`*.msv1.invalid`, `pamx1.hotmail.com`, `*.invalid`)
    clasificados como `type: 'verification'` y excluidos de filtrado, bypass de SEG, DANE, IP, RBL
    y cobertura MTA-STS.
- **Ataques más probables ampliados** (`js/attacks.js`): añade bypass de SEG (`high`), takeover
  de subdominio confirmado (`high`), subdominios de correo suplantables (`medium`), SPF PermError
  (`medium`) y nuevos señuelos B2B (ITSM, RRHH, DevOps y colaboración ampliada).
- **Base de conocimiento `KB 3.7.1`** (`js/knowledge.js`, `js/rdap.js`, `js/awarenessDetector.js`):
  - MX ICES: `cf-emailsecurity.net` (Cloudflare Email Security / Area 1).
  - DMARC RUA: `dmp.cisco.com` (Cisco Domain Protection), `vali.email` (Valimail),
    `tmes.trendmicro.` / `trendmicro.com` (Trend Micro).
  - TLS-RPT: añadidos `dmarcian.com`, `easydmarc.com`, `ondmarc.com`, `powerdmarc.com`,
    `uriports.com`, `dmarc-reports.cloudflare.net`, `vali.email`, `dmarcanalyzer.com`,
    `sendmarc.com`, `dmarcly.com` y `dmp.cisco.com`.
  - SPF: `exacttarget.com` (Salesforce Marketing Cloud), `qualtrics.com`, `mcsv.net` (Mailchimp
    generalizado), `stspg-customer.com` (Atlassian Statuspage) y `avature.net` (Avature).
  - NS empresariales: `akam.net` (Akamai Edge DNS), `googledomains.com` (Google Cloud DNS),
    `foundationdns.` (Cloudflare), `nsone.net` (IBM NS1 Connect), `f5cloudservices.com`,
    `ultradns.`, `cscdns.` y `azure-dns.net/.org/.info`.
  - Más de 40 verificaciones TXT B2B (`zoom_verify_`, MongoDB, Infoblox, Jamf, TeamViewer,
    HashiCorp, VMware Cloud, Autodesk, Dynamics 365, SFMC, HackerOne, Cursor, Sage Intacct,
    `atlassian-sending-domain-verification`, `psm.knowbe4.com`, `sosafe-domain-verification`,
    Atlassian Statuspage, Twilio Segment, Pendo, GoTo/LogMeIn, etc.) y `'ascio'` en registradores
    corporativos.

### Cambiado

- **Plan de remediación opcional (opt-in)**: `showRemediationPlan` pasa a estar desactivado por
  defecto en Ajustes; cuando está apagado se ocultan `#panel-remediation` y `#nav-remediation-pill`
  y se omite el anexo de remediación de todas las exportaciones (HTML/PDF/Word/Docs, Markdown y
  JSON).
- **Refinamiento del mapa de Tech Stack** (`js/techStack.js`):
  - Los SEGs fuera de ruta (solo en SPF o TXT, p. ej. Forcepoint sin estar en el MX) se etiquetan
    con su señal real (`spf`/`txt`) en lugar de `seg` entrante.
  - Se excluye el ruido genérico de `google-site-verification` y `apple-domain-verification` de
    `cloud_infra`.
  - Se unifican alias de proveedores entre Awareness, DMARC RUA, SEG y TXT (`KnowBe4`,
    `Trend Micro Email Security`, Proofpoint, Cofense, Barracuda, SafeTitan).
- **Señuelo `Figma`**: movido de `lure_devops` a `lure_collab` en `js/attacks.js`.

### Corregido

- **Falso `hybrid` en `mailHosting.js` con `autodiscover` tras CDN**: cuando todas las IPs de
  `autodiscover` pertenecen a un ASN de CDN (p. ej. `wc.shopify.com` tras Cloudflare), ya no se
  suma `autodiscover_own_domain`.
- **Google Workspace detrás de un SEG**: `mailHosting.js` valora `dkim_google` (`google._domainkey`,
  peso `0.8`), evitando veredictos `undetermined` en dominios como `salesforce.com` y
  `atlassian.com`.
- **Includes SPF propios con guion bajo (`_`)**: `validHost` en `js/analyzer.js` permite `_` para
  reconocer `_spf.*` y `_countries.*` como marca propia (`sameBrand: true`).
- **Prioridad de IdP reconocido** (`js/identity.js`, `js/techStack.js`): cuando coexisten varios
  `DirectFedAuthUrl`, se prioriza un proveedor identificado frente a un host `unknown`, y el Tech
  Stack omite hosts desconocidos sin nombre si ya hay un IdP reconocido.
- **Sin falsos positivos de `subdomain_takeover`** (`js/attacks.js`): exige `takeoverProvider`
  confirmado para evitar falsos `HIGH` en CNAMEs colgados no reclamables (AWS ALB, Tableau).
- **Precedencia de reenvío/parking en `lookalike.js`**: `MX_PARKING` y `MX_FORWARDING` se evalúan
  antes que `identifyMX(...).type === 'provider'`.

## [5.8.0] - 2026-12-25

Mayor precisión DNS/RFC, TTLs visibles en todos los registros, panel en vivo de Plan de
remediación, exportación JSON, paridad completa de Markdown, mejoras de navegación y modo
claro/oscuro, y corrección de 7 fallos detectados en auditoría.

### Añadido

- **Panel en vivo de Plan de remediación** (`js/ui/remediationPanel.js`): los registros DNS y el
  fichero MTA-STS propuestos por `remediation.js` se muestran directamente en la interfaz web con
  botón de copia por propuesta.
- **Exportación JSON** (`generateReportJSON` / `exportToJSON` y botón `#export-json-btn`):
  descarga estructurada del análisis, la puntuación y el plan de remediación.
- **TTLs DNS visibles** (`formatTtl`): se capturan los TTL de las respuestas DoH (tanto JSON de
  Google/Cloudflare como binario RFC 8484 de Quad9) y se muestran en MX, SPF, DMARC, DKIM, BIMI,
  MTA-STS, TLS-RPT y en los informes exportados.
- **Navegación rápida, filtro de hallazgos y enlace compartible**: barra `#panel-nav` para saltar
  entre paneles, filtro por severidad (`Todo / Errores / Avisos`) en la tarjeta de puntuación,
  soporte de `popstate` (Atrás/Adelante), limpieza de `?domain=` en «Nuevo análisis» y botón
  «Copiar enlace».
- **Modo claro / oscuro** (`#theme-toggle-btn`, persistido en `localStorage` con respaldo en
  `prefers-color-scheme`) y nueva paleta `[data-theme="light"]`.
- **Icono PNG 180×180 (`apple-touch-icon.png`)** para iOS/PWA y separación de `any` y `maskable`
  en `manifest.webmanifest`.

### Cambiado

- **Paridad completa del informe Markdown** con el informe HTML/PDF: incluye hospedaje del correo,
  SEG/ICES con confianza y evidencia, servicios terceros de SPF, awareness completo (evidencias,
  notas, señales indirectas y avisos), tabla de parecidos de 6 columnas con alertas, NS,
  verificaciones TXT, SRV, RBL por MX, autorización externa DMARC (RFC 9990) y notas de remediación.
- **Limpieza SPF ampliada** en `spfRemediations()`: retira el mecanismo obsoleto `ptr`, deduplica
  `include:` repetidos y elimina términos inalcanzables situados tras `all`.
- **Precisión DNS/RFC**:
  - `getSPF()` es insensible a mayúsculas y exige límite de token (`/^v=spf1(?:\s|$)/i`).
  - `finding_spf_too_long` evalúa cada tramo `<character-string>` individual en bytes UTF-8
    (`extractTxtChunks`) en vez de la cadena ya concatenada.
  - Bypass de SEG detectado también cuando coexiste un MX secundario propio (`self`) o desconocido
    (`unknown`) junto al gateway (`finding_filter_bypass_host`).
  - Auditoría de bloqueo defensivo (`v=spf1 -all` + DMARC `p=reject`) en los dominios parecidos
    propios identificados automáticamente por DNS.
  - Distinción en Subdomain Takeover entre CNAME huérfano confirmado (`NXDOMAIN`) y delegación
    hacia proveedores SaaS con DNS wildcard (`wildcard_saas`).
  - `getAutodiscover()` consulta `A` y `AAAA` en paralelo; `getMTASTS()` y `getTLSRPT()` detectan
    múltiples registros TXT conflictivos (RFC 8461 §3.1 / RFC 8460 §3.1).
- **Accesibilidad y build**: restauración uniforme del foco al cerrar cualquier modal (también con
  `Escape`), `aria-label` en `#add-kb-close` y `#dkim-info-close`, eliminación de estilos inline en
  modales/cabeceras y minificación de `css/style.css` con `esbuild` en `scripts/build.mjs`.

### Corregido

- **RBL en exportación Markdown**: `generateReportMarkdown()` desestructuraba `{ listed }` sobre el
  número devuelto por `rblListedCount()`, reportando siempre las IPs como limpias.
- **Código de país en IPs MX**: `mxNetworkView()` ahora lee `intel.cc` (el campo real de
  `getIpIntel()`), manteniendo `intel.country` por compatibilidad.
- **Enlaces de salto del scorecard**: `findingTargetPanel()` enlaza correctamente
  `finding_filter_*`, `finding_tls_rpt_*`, `finding_transport_not_applicable`,
  `finding_sender_surface*`, `finding_dns_zone_servfail`, `finding_dmarc_reporting_*` y
  `finding_dmarc_ruf_only`.
- **Falsos subdominios con correo por herencia de CNAME**: `checkMailSubdomains()` descarta SPF y
  MX heredados del destino cuando el subdominio tiene un `CNAME` (RFC 1034 §3.6.2).
- **«Forzar refresco» y guardado de Ajustes**: vacían ahora las cachés de Certificate Transparency
  (`clearCtCache`) y RDAP (`clearRdapCache`), además de DNS.
- **`splitTxt()` en `remediation.js`**: reserva el octeto del espacio final en fragmentos
  intermedios para no emitir nunca cadenas TXT de 256 octetos (RFC 1035).
- **Fechas y números del visor DMARC RUA en alemán**: usa `getLocale()` (`de-DE`, `es-ES`, `en-US`)
  en lugar de fijar `en-US` para idiomas distintos del español.
- **Compatibilidad Windows en `scripts/build.test.js`**: eliminado el hashbang innecesario de
  `scripts/build.mjs` que fallaba al transformarse en Vite con saltos CRLF.

### Eliminado

- **Botón manual «Es nuestro / No es nuestro»** (`js/ownLookalikes.js`), pensado solo para
  dominios propios y sustituido por la detección automática por DNS.

## [5.7.0] - 2026-12-21

Menos dependencia de servicios frágiles, textos que no afirman más de lo que el DNS permite
saber y una nota de privacidad. **La nota de los dominios no cambia de fórmula.**

### Añadido

- **Nota de privacidad y aviso** en el pie, en los tres idiomas: qué servicios reciben la IP
  del visitante y el dominio, qué se guarda en el navegador y qué hace el Worker.
- **Certificados a través del servicio propio** (`GET /ct` en `worker/realm.js`), con caché de
  24 horas y Certspotter autenticado si se configura el secreto `CERTSPOTTER_KEY`. Si no
  contesta, el navegador pregunta a crt.sh y Certspotter como hasta ahora.
- **«Es nuestro / No es nuestro»** en cada dominio parecido. La marca se guarda solo en el
  navegador y saca el dominio de los avisos y de los ataques posibles.
- **Licencias SIL OFL** de Outfit y JetBrains Mono junto a las tipografías.

### Cambiado

- **Riesgo de los dominios parecidos.** Ser nuevo solo es riesgo alto si además puede enviar
  correo; con más de 5 años de registro el riesgo baja un nivel. El aviso ya no dice que
  tenga «el perfil de un dominio preparado para un ataque»: describe lo que se ve.
- **«No se puede suplantar» pasa a «Es difícil suplantar»:** depende de que el servidor que
  recibe respete el DMARC.
- **«Usan {servicio}» pasa a «Podrían usar»:** un token TXT puede ser antiguo.
- **Los textos de Ajustes y del pie** decían que no se almacenaba nada y que con un resolver
  propio el dominio no salía; ahora cuentan lo que hace la app.
- **El Worker limita las peticiones por IP** (40 por minuto) y rechaza las que no vienen de la app.
- **Nombres, IPs y ASN ficticios** en los tests y en los ejemplos de la documentación.

### Corregido

- **Quad9 no funcionaba:** retiró su API JSON. Ahora se le pregunta con el formato binario
  de RFC 8484 (`js/dnsWire.js`).
- **Firmas de awareness caducadas:** fuera `phish.sophos.com`, `sophosmail.com`,
  `yourmantra.com` y el include de `bpidtr.com`; Barracuda se reconoce por `phishline.com` y
  su rango de envío.
- **Los diálogos largos no se podían desplazar:** en Ajustes, el título, el botón de cerrar y
  Guardar quedaban fuera de la pantalla en ventanas bajas.
- **Móvil y tableta:** los dominios parecidos y los subdominios se muestran como tarjetas, con
  el riesgo a la vista; ya no se cortan los MX, la reputación, la tabla SPF ni el botón de
  cómo se calcula la nota.
- **Panel de DNS avanzado:** una etiqueta de cierre de más sacaba varias tarjetas de la rejilla.
- **Textos sin traducir** en inglés y alemán: las notas de awareness y las categorías TXT.

### Eliminado

- **La lista `b.barracudacentral.org`** de la comprobación de reputación: no está claro que
  sus condiciones permitan consultarla sin registrarse.

## [5.6.0] - 2026-12-14

### Añadido

- **Base de conocimiento ampliada (`KB 3.5.0`):**
  - **SEG e ICES europeos (`KB.mx` / `KB.spf`):** añadidos **Iberlayer** (*Email Guardian* / *DMARC Protector*), **Heimdal Email Security**, **Retarus Email Security**, **Vade**, **Mailinblack**, **Altospam** (`altospam.com` / `oktey.com`), **SEPPmail**, **Cloudflare Email Security (Area 1)** en MX (`mxrecord.mx` / `mxrecord.io`), **Trustifi** (`_spf.trustifi.com`) y `hornetdmarc.com` de Hornetsecurity.
  - **Proveedores españoles y servicios DMARC/SPF:** añadidos **Arsys** (`servidoresdns.net`), **Dinahosting**, **Acens**, **cdmon**, **Nominalia** y **PowerDMARC** (`powerspf.com` / `dmarc-dns.com`), además de `hornetdmarc.com`, `iberlayer.com` y `dmarc-reports.cloudflare.net` en `KB.dmarc_reporters`.
- **Botón rápido de clasificación en el panel MX:** los registros MX externos no identificados muestran ahora un botón compacto **`+ Clasificar`** (`ES/EN/DE`) en la propia fila para abrir el modal de base de conocimiento personalizada con el dominio ya rellenado.
- **Agrupación compacta por ASN en el panel MX:** cuando un MX resuelve a varias IPs bajo el mismo ASN, se agrupan visualmente para mostrar el ASN una sola vez en lugar de repetirlo en cada chip.

### Cambiado

- **Reparto equilibrado del perfilado IP→ASN entre los MX:** el cupo de 6 IPs prioriza ahora la primera IP de cada MX antes de completar las IPs adicionales del primero, evitando que los MX secundarios se queden sin información de ASN.
- **Nombres de fabricante unificados entre señales:** normalizados `Avanan (Check Point Harmony Email)`, `Darktrace`, `Tessian (Proofpoint)` y `Trellix (McAfee)` entre `KB.mx`, `KB.spf`, `KB.txt_verification` y `KB.dkim_security_selectors` para que todas sus señales se fusionen en una sola tarjeta.

### Corregido

- **Coincidencia por límites de etiqueta en `identifyMX`:** los prefijos de appliance (`esa`, `smg`, `gwia`, `ironport`) exigen ahora dígito, guion o fin de etiqueta (`esade.empresa.es` o `smglobal.empresa.com` ya no dan falso positivo con Cisco/Symantec), y los dominios MX comprueban límites de etiqueta DNS en vez de subcadenas arbitrarias (`mygoogle.com` o `google.com.evil.net` ya no casan con Google Workspace).
- **MX compartidos de SEG en dominios parecidos (`SHARED_MX`):** coincidir en MX compartidos por todos los clientes de **Iberlayer**, **Hornetsecurity**, **Vade Cloud**, **SpamExperts**, **Symantec MessageLabs**, **Sophos**, **Heimdal**, **Cloudflare Area 1** o **Trend Micro** compartido (`in.tmes.trendmicro.*`) ya no clasifica un dominio parecido ajeno como propio (`own`).
- **Prioridad inmediata de entradas MX personalizadas:** al guardar una regla MX desde el modal se antepone en `KB.mx` (`unshift`) al instante, igual que al recargar desde `localStorage`.

## [5.5.0] - 2026-12-06

### Añadido

- **Detección ampliada de dominios parecidos propios (`dmarc_shared` y `txt_token`)**
  en `js/lookalike.js`, `js/api.js` y `js/analysis.js` sin añadir consultas DNS extra:
  reconoce como propios los parecidos que comparten con el auditado un destino de informes
  DMARC corporativo (excluyendo agregadores públicos de `KB.dmarc_reporters` y dominios
  freemail salvo coincidencia exacta) o un token TXT de verificación de propiedad idéntico
  de alta entropía (`google-site-verification=`, `MS=`, `atlassian-domain-verification=`…),
  mostrando el motivo concreto en la UI y los informes.
- **Conflicto de `_autodiscover._tcp` SRV frente a la plataforma de buzón**
  (`detectAutodiscoverSrvConflict` en `js/analyzer.js`): emite un aviso (`warning`) cuando
  el SRV apunta a un tercero ajeno a la plataforma cloud confirmada (Microsoft 365 o Google
  Workspace) y no pertenece al propio dominio o marca (p. ej. restos de cPanel/hosting).
- **Higiene y superficie completa en SPF:**
  - `collectSpfDuplicateIncludes()` detecta `include:` evaluados varias veces en el árbol
    SPF y cuenta los lookups desperdiciados (`info`, o `warning` con ≥ 8 lookups).
  - La superficie de envío (`senderSurface`) incluye también rangos e IPs literales
    directas (`ip4:`/`ip6:` autorizados).
  - `identifySPFService()` reconoce `include:` desconocidos que comparten marca con el
    dominio auditado (`sameBrand`, etiquetados como «Dominio propio / marca»).
- **Aviso «Listo para activar enforcement» con nota proyectada (`enforcementReady`):**
  mantiene el techo de `45 (D)` cuando DMARC está en monitorización, pero si SPF, DKIM e
  informes RUA ya están sanos calcula e informa la nota exacta que alcanzaría el dominio
  solo pasando a `p=reject`, en la tarjeta, el desglose, la metodología y los informes.

### Cambiado

- El panel «Ataques más probables» pasa a llamarse **«Posibles ataques a los que está
  expuesto»** (en, de: equivalentes), con una introducción menos tajante.
- **Pastilla de postura en `p=quarantine`:** conserva `posture.key = 'protected'` pero
  se muestra como **«Protegido (cuarentena)»** (en: *Protected (quarantine)*, de:
  *Geschützt (Quarantäne)*) para alinearse con el aviso de riesgo medio en *Posibles
  ataques* sin cambiar la nota.

### Corregido

- **El tenant de Microsoft Entra ya no infla la confianza de buzones de otro proveedor**
  (`js/mailHosting.js`): cuando los buzones están confirmados en Google Workspace, Zoho u
  otro proveedor distinto de Microsoft, `entraTenant` se conserva como dato informativo
  sin sumar peso a la confianza de la plataforma de buzón.
- **El buzón manda sobre un dominio «gestionado» en Microsoft.** Un dominio dado de alta
  en un tenant de Microsoft con los buzones en Google Workspace salía con la página falsa
  de Microsoft 365 como ataque; ahora sale la de Google. Con correo en servidor propio u
  hosting, el de Microsoft 365 baja a media, y el panel de inicio de sesión lo aclara.
- **Dominios parecidos montados en Google Workspace ya no pasan por propios.** Coincidir
  con el auditado en MX que comparten todos los clientes de un proveedor (Google, Zoho,
  iCloud, Proton, Fastmail, Mimecast, GoDaddy, OVH, IONOS…) o en los NS por defecto de un
  registrador no prueba que el parecido sea del mismo dueño.

## [5.4.0] - 2026-12-06

### Añadido

- **Inicio de sesión en Microsoft 365: gestionado o federado, y con qué proveedor.**
  Microsoft dice a cualquier navegador cómo inicia sesión un dominio: si lo resuelve Entra
  ID (*Managed*) o si lo delega en otro proveedor de identidad (*Federated*), cuya URL
  incluye. El panel del proveedor muestra ahora «Federado con Okta (acme.okta.com)»,
  «Gestionado por Microsoft Entra ID» (con aviso si hay Seamless SSO, es decir, un Active
  Directory local sincronizado) o «El dominio no consta en Microsoft 365». Reconoce Okta,
  Duo, OneLogin, PingOne, JumpCloud, Auth0, CyberArk, Google, Cloudflare Access,
  Workspace ONE, IBM Verify y SecureAuth por su dominio, y AD FS, PingFederate,
  Shibboleth, NetIQ, ForgeRock y Keycloak por la ruta estándar en un servidor propio
  (`KB.identity_providers`, `js/identity.js`). Dice también lo que no puede concluir:
  «gestionado» no excluye otro proveedor para otras aplicaciones o como MFA.
- **Proveedor de identidad publicado en el DNS:** los registros TXT `DirectFedAuthUrl`
  (federación directa de Microsoft Entra con otras organizaciones), `v=zoomadn` (dominio
  asociado de Zoom) y `duo_sso_verification` revelan el proveedor sin consultar a nadie.
  Sirven de respaldo cuando la consulta a Microsoft está apagada o falla.
- **Worker propio para esa consulta (`worker/realm.js`, Cloudflare Workers).** El servicio
  de Microsoft no envía CORS, así que una página estática no puede leerlo. El Worker solo
  acepta un nombre de dominio válido, solo pregunta a `login.microsoftonline.com`, quita de
  la respuesta la query de la URL del proveedor (lleva el usuario consultado), solo da CORS
  a la app publicada y al servidor local, y no guarda nada (respuesta cacheada 6 h en el
  borde). Se consulta automáticamente; se apaga en Ajustes (`lookupIdentityRealm`). Un
  fallo se muestra como fallo, nunca como «no usa nada». `npm run deploy:worker` lo
  publica.
- **Ataques más probables (`js/attacks.js`, panel nuevo al principio de los resultados).**
  Reglas fijas que convierten lo que se sabe del dominio en los ataques que mejor encajan,
  cada uno con su nivel y la prueba en la que se apoya: correos falsos desde el propio
  dominio o desde un subdominio (según el DMARC efectivo), fraude desde un dominio parecido
  de riesgo alto o medio, página falsa de inicio de sesión del proveedor que usan (Okta con
  fatiga de MFA, Duo, AD FS con prueba masiva de contraseñas, Google, Microsoft 365 con
  phishing de código de dispositivo, Google Workspace con permisos OAuth) y señuelos de los
  servicios que verifican el dominio (documentos para firmar, archivos compartidos, Jira o
  Confluence, reuniones, herramientas de colaboración). Los señuelos por servicio nunca
  pasan de «media»: un token TXT puede ser un resto. Se repinta cuando llegan los dominios
  parecidos y avisa mientras se buscan. No puntúa.
- **«¿Se puede suplantar el dominio?» en lenguaje llano, encima del panel DMARC.** Una
  tarjeta por estado (sin DMARC, no válido, `p=none`, `quarantine`, `pct` parcial,
  subdominios con `sp=none` o `np=none`, protegido) con un ejemplo práctico con una
  dirección del propio dominio, hasta dónde llega el riesgo y cómo se cierra.
- Las tres novedades van también en el informe HTML (Docs, Word, PDF) y en Markdown, en
  español, inglés y alemán.
- **Tokens TXT de colaboración (`KB_VERSION = 3.4.0`):** Zoom, Cisco Webex, Slack, Adobe
  Acrobat Sign, Adobe, Dropbox, Box, Notion, Miro y Smartsheet, con prefijos comprobados
  contra registros reales.

## [5.3.0] - 2026-12-01

### Añadido

- **Análisis DKIM y DANE visible en interfaz e informes:** cada selector DKIM muestra
  algoritmo (RSA/Ed25519), longitud en bits, estado (`Válida`, `Revocada (p=)`,
  `Modo prueba (t=y)`, `Clave débil (<1024)`, `RSA 1024 (legado)`, `Clave malformada`) y
  su destino `CNAME` cuando está delegado; DANE decodifica cada registro TLSA
  (`parseTLSARecord`, RFC 6698) junto con el estado de validación DNSSEC por servidor MX.
  Se añade también `selector2` a los selectores comunes DKIM.
- **Coste por rama, void lookups y macros en el árbol SPF:** cada `include:`/`redirect=`
  muestra su coste acumulado (`+N`), los mecanismos sin respuesta aparecen marcados como
  `Void` (con banner resumen cuando existen) y los mecanismos con macros SPF (`%{...}`)
  se etiquetan como `Macro` en lugar de generar falsos void lookups.
- **Ampliación de vendors de Awareness y cabeceras (`AWARENESS_DICT_VERSION = 2026-12-01`,
  `KB_VERSION = 3.3.0`):** firmas enriquecidas para `Hoxhunt` (IPs y `X-Hoxhunt-Token`),
  `SoSafe` y `Riot / Mantra` (también en el analizador de cabeceras), e incorporación de
  `CybSafe`, `BullPhish ID`, `SafeTitan (TitanHQ)`, `CultureAI`, `OutThink` y `CanIPhish`,
  junto con entradas adicionales en `headerAnalyzer.js`.
- **Exportación a Markdown (`.md`):** botón **Markdown** (`#export-md-btn`) y funciones
  `generateReportMarkdown()` / `exportToMarkdown()` en el chunk diferido `export.js`, con
  aviso si la exportación se realiza mientras aún quedan análisis en segundo plano.
- **Cobertura ampliada de `lookalike.js`:** generación de afijos BEC (`affix`), errores de
  teclado QWERTY (`keyboard`) y homoglifos IDN en Punycode `xn--` (`idn_homoglyph`),
  evaluados como riesgo alto si pueden enviar correo autenticado.
- **Detección de Subdomain Takeover / CNAME colgante y detalle SPF en `mailSubdomains.js`:**
  comprueba si un CNAME de subdominio apunta a `NXDOMAIN` y reconoce proveedores SaaS
  habituales (`detectTakeover()`), además de resumir servicios y calificador SPF por
  subdominio (`summarizeSubdomainSpf()`).
- **MX enriquecido con IPs, ASN y anomalías RFC 5321:** `getHostNetworkInfo()` muestra IPs
  resueltas, ASN / proveedor / país en el panel MX e informes, y añade hallazgos
  informativos si un MX usa `CNAME`, carece de IP o resuelve a IPs privadas/no enrutables.
- **Pulido de UX:** hallazgos clicables para saltar al panel correspondiente, botones para
  auditar con un clic dominios parecidos y subdominios, botones para copiar registros
  SPF/DMARC/DKIM, indicador de tareas en segundo plano y enlace discreto a ajustes desde
  la búsqueda para descubrir las herramientas avanzadas.
- **Aviso cuando un parecido es de riesgo alto**, encima de la tabla y en el informe
  (sección y resumen ejecutivo), para cualquier dominio analizado. Explica por qué
  importa: un parecido recién registrado que ya recibe correo suele prepararse pocas
  semanas antes de usarse en fraudes de pago (BEC) o phishing, y un homoglifo que puede
  enviar es casi indistinguible en una bandeja de entrada. Siempre aclara que no prueba
  que haya un ataque en marcha.
- **Veredicto de riesgo de cada dominio parecido**, con reglas fijas y sus motivos a la
  vista:
  - **Alto:** recibe correo y se registró hace menos de 90 días, o es un homoglifo que
    puede enviar correo autenticado.
  - **Medio:** puede enviar correo autenticado (buzones en un proveedor o un SPF que lo
    autoriza).
  - **Bajo:** no recibe correo, o solo lo reenvía o lo aparca.
  - **Propio:** vinculado al dominio auditado.

  La columna "Riesgo" sustituye a "Estado", el panel y el informe ordenan por riesgo y
  la insignia cuenta los de riesgo alto ("1 de riesgo alto") o, si no hay, los de medio.
  No puntúa.
- **Antigüedad de los dominios parecidos.** Los que reciben correo llevan su fecha de alta,
  que se pide por RDAP al registro de su TLD. Un parecido registrado hace menos de 90 días
  sale en rojo ("Nuevo: hace 34 días"): es la señal más clara de una campaña en
  preparación. Muchos ccTLD (`.es`, `.de`, `.io`…) no publican RDAP; en los que se miran
  en CT, el historial de certificados de crt.sh hace de respaldo ("Certificados desde
  2021").

### Corregido

- **Un certificado de hace menos de 30 días ya no es alarma por sí solo.** Let's Encrypt
  renueva cada 60 días, así que en cualquier dominio con HTTPS salía "Reciente" la mitad
  del tiempo, aunque llevase años registrado. Ahora es
  "Reciente" (rojo) en un dominio nuevo, "Renovado" en uno antiguo y "Emitido", sin
  alarma y explicando por qué, cuando no se sabe la antigüedad. "Hace 0 días" pasa a
  "hoy".
- **Singulares** en los paneles de dominios parecidos y subdominios con correo: "1
  variante no se pudo resolver", "1 no se pudo consultar", "1 suplantable".
- `identifyMX` recibe el dominio organizativo (`result.dmarcOrgDomain`) en `mxPanel.js`
  para evitar marcar MX de subdominios propios como externos no identificados.
- `_probeVoidLookup` y `getSPFLookupTree` ignoran macros RFC 7208 (`%{...}`) al sondear
  void lookups.

- **"Filtro de entrada (MX)" nombraba al proveedor deducido del SPF aunque el MX
  apuntara a un gateway.** En un dominio con el MX en Proofpoint y un
  `include:_spf.google.com`, el panel y el informe decían "Google Workspace · SPF
  include: _spf.google.com". El SPF dice quién envía, no quién recibe: si el MX entrega a
  un SEG o a un ICES en modo inline, ese es el filtro de entrada y la fuente es el MX. La
  nota no cambia (ya lo valoraba así), y la tarjeta "Proveedor de correo" del resumen
  sigue nombrando al proveedor.
- **Lo mismo con un MX propio o desconocido.** Un Exchange híbrido con el MX en casa y
  Microsoft 365 en el SPF salía como "Microsoft 365". Ahora el bloque responde solo con
  el MX: "Servidor propio" si cuelga del dominio, "No identificado" si es de un tercero
  que no se reconoce (con el MX de menor prioridad como fuente) y "No aplica" sin MX.
- **La tabla de dominios parecidos partía los nombres letra a letra.** Compartía fila con
  "Subdominios con correo" a media anchura, y la columna MX encogía hasta un carácter.
  Las dos tablas ocupan ahora todo el ancho, los nombres se parten por los puntos y el
  panel de subdominios ya no se estira hasta la altura del de al lado cuando está vacío.
- **Las variantes registradas sin MX se pliegan.** Suelen ser la mayoría (34 de 40 en
  un dominio medido) y alargaban el panel hasta esconder las que reciben correo. Ahora van
  en un desplegable, con su dominio y su técnica.

## [5.2.1] - 2026-10-20

### Corregido

- **La insignia de "Subdominios con correo" decía "Sin suplantables" sin haber comprobado
  nada** cuando los logs de certificados no devolvían nombres (crt.sh caído y la cuota de
  Certspotter agotada). El panel ya lo explicaba, pero la insignia se leía como una
  respuesta. Ahora muestra "—", como cuando la búsqueda falla.

## [5.2.0] - 2026-10-20

Más rápida y con más contexto. El resultado llega entre dos y cuatro veces antes, la app
pesa menos de la mitad al abrirse, y el análisis aprovecha mejor lo que ya consultaba:
los certificados públicos del dominio, el tenant de Microsoft y la muestra con la que se
calibraron las letras. El informe exportado trae un anexo con los registros que
corregirían lo encontrado. **La nota no cambia** (salvo el caso de DKIM de "Corregido"):
las de 5.1 y 5.2 son comparables.

### Rendimiento

- **Cada consulta espera solo a lo que necesita.** El análisis ya no avanza por etapas
  (existencia del dominio → todo lo demás → DANE y RBL → hospedaje → autorización DMARC):
  DANE y la reputación salen en cuanto se conocen los MX, la autorización de informes en
  cuanto se conoce DMARC, los selectores DKIM fijos sin esperar al SPF, y las sondas de
  cada nivel del árbol SPF a la vez que sus `include`. Medido con DoH de Google, las
  mismas notas y la caché vacía, en tres dominios: de 2,2 s a 0,6 s, de 2,1 s a 0,7 s y
  de 1,1 s a 0,7 s.
- **Sin la espera fija de 300 ms** antes de pintar el resultado.
- **Cola DNS con prioridad, tope por zona y cancelación.** El tope de 6 consultas a la
  vez protege a los autoritativos del dominio auditado; ahora es por zona (con un techo
  global de 16), así que los dominios parecidos, las DNSBL o Team Cymru ya no esperan
  detrás. Lo de segundo plano va con prioridad baja y nunca ocupa más de 10 huecos. Y
  lanzar otro dominio cancela el análisis anterior: lo que tenía en cola sale sin pedirse,
  en vez de hacer esperar al nuevo detrás de cientos de consultas.
- **Dos SERVFAIL bastan.** Si Google y Cloudflare dicen SERVFAIL, ya no se pregunta a
  Quad9, que con una zona rota no contesta hasta agotar los 8 s del tiempo límite (un PTR
  roto de un MX retenía así el resultado entero más de 15 s). Lo de segundo plano tampoco
  reintenta: un nombre que no responde queda como "sin resolver".
- **Certificate Transparency en paralelo.** Los logs CT se piden al empezar y se esperan
  junto a las sondas DNS, no antes. crt.sh, solo con certificados vigentes y sin
  duplicados (con dominios grandes la respuesta pesaba megas); si tarda más de 4 s entra
  Certspotter, y si acaba de caerse se va directo a Certspotter durante 5 minutos.
- **La app se empaqueta al publicarse** (esbuild): minificada, con un hash en cada nombre
  y precarga de lo que se usa al arrancar. La carga inicial pasa de 33 módulos en cascada
  y 215 KB comprimidos a 5 ficheros y 89 KB. El inglés, el alemán, el informe exportable y
  el detector de awareness se descargan solo si se usan, y el service worker sirve de
  caché lo que lleva hash, sin preguntar a la red.
- **Conexión anticipada con el resolver DoH** al enfocar el buscador.

### Añadido

- **Tenant de Microsoft Entra.** El documento OIDC público de Microsoft dice si el dominio
  está en un tenant (con su ID y su región), también con un gateway delante del MX. Se
  muestra en el panel de hospedaje y en el informe, y refuerza una pista de nube que ya
  existía, pero nunca decide sola: tener tenant solo dice que la organización usa algún
  servicio de Microsoft (google.com tiene uno). El tenant de cuentas personales, que el
  endpoint devuelve para dominios como gmail.com, no cuenta.
- **Subdominios con correo**, un panel nuevo. De los nombres vistos en certificados
  públicos se consultan los que parecen enviar correo (news., marketing., mail.…, como
  mucho 15): su SPF, sus MX y la política DMARC que les aplica, la suya o la heredada con
  `sp`. Un `p=reject` con `sp=none` deja suplantable justo el subdominio de los boletines,
  y desde el ápex no se ve. Informa, no puntúa.
- **Certificados de los dominios parecidos.** Los 3 primeros que reciben correo se buscan
  en los logs CT: un certificado emitido hace 30 días o menos sale en rojo, porque suele
  preceder a una campaña. Si los logs no responden, "no comprobado".
- **El hospedaje del correo usa los certificados.** Un `owa.`, `webmail.` o `exchange.`
  en un certificado refuerza la pista de servidor propio cuando ya había otra (la señal
  existía desde la v3.3, sin conectar). El panel se recalcula cuando llegan los logs.
- **Anexo del informe: registros de corrección**, listos para copiar: la escalera DMARC
  hasta `reject` (conservando los destinos de informe), el registro que debe publicar un
  destino de informes externo sin autorizar, el SPF corregido (fusión de varios
  registros, `include` rotos fuera, `~all`, y los `include` más caros aplanados si pasa
  de 10 consultas), MTA-STS (el TXT y el fichero, en testing y luego enforce, con los MX
  reales) y TLS-RPT. Los buzones inventados van marcados como ejemplo.
- **Comparación con la muestra.** La tarjeta de nota y el resumen del informe dicen dónde
  queda la letra frente a los 61 dominios de la calibración: "Mejor que el 20 % de una
  muestra de 61 grandes empresas; el 61 % tiene también una B".
- **Ajuste "Consultar el tenant de Microsoft"**, activado por defecto.

### Corregido

- **DKIM ya no se pierde si falla la consulta del SPF.** Los selectores esperaban al
  registro SPF y, si este fallaba, DKIM salía como "no comprobado" aunque estuviera
  publicado. Es el único caso en que la nota puede cambiar respecto a 5.1.
- **El service worker borraba las cachés de otros proyectos** publicados en el mismo
  origen (`*.github.io`): solo toca ya las suyas. Además conserva la generación anterior,
  para que una pestaña abierta de la versión de antes siga pudiendo cargar sus trozos.
- **El despliegue publicaba los tests** de `js/ui/` (`*.dom.test.js`). Ahora solo se
  publica `dist/`.
- **Las consultas de autorización DMARC externa** iban una detrás de otra; van a la vez y
  conservan el orden.

### Privacidad

- **Nuevo tercero: `login.microsoftonline.com`**, que recibe el dominio auditado para la
  consulta del tenant. Va a Microsoft, nunca a un servidor del dominio auditado, y se
  apaga en Ajustes. Declarado también en el `connect-src` de la CSP.
- **Certificate Transparency ya no es solo cosa del detector de awareness**: crt.sh y
  Certspotter reciben también, como mucho, los 3 dominios parecidos que reciben correo.

### Interno

- **`js/ct.js`**: los logs CT, compartidos por awareness, hospedaje, subdominios y
  parecidos, con caché de una hora y deduplicación de consultas en vuelo.
- **`js/remediation.js`** (anexo), **`js/mailSubdomains.js`** (subdominios),
  **`js/docsExport.js`** (portapapeles de Google Docs, que en Safari tiene que escribirse
  dentro del clic, aunque el informe aún se esté descargando).
- **Diccionario por idioma en `js/i18n/`.** El español viaja con la app (es el idioma por
  defecto, el del HTML y el de respaldo); `ensureLanguage()` carga los demás.
- **`scripts/build.mjs`** y `npm run build`. Un test construye el sitio y comprueba que
  todo lo referenciado existe, y que el motor de análisis minificado da la misma nota que
  sin construir: al minificar, las reglas de la nota se buscaban por `Function.name` y
  perdían su presupuesto (nota 0). Ahora la regla se identifica por su clave.
- La CI también construye, y Pages publica `dist/`.

## [5.1.0] - 2026-09-24

La nota se revisa para que sea más justa con lo que no se ve desde fuera, se calibra contra
dominios reales y, sobre todo, se explica.

### Cambiado: la nota

- **Filtrado solo nativo: de 50 a 65.** Microsoft 365 o Google filtran de verdad, y hoy
  compiten con muchos gateways. Defender for Office 365 y los ICES que trabajan por API no
  dejan rastro en el DNS: la diferencia con un gateway en el MX se mantiene, pero ya no es un
  castigo de letra.
- **Un MX sin identificar ya no sale de la media: vale 65,** igual que el nativo. Al sacarlo,
  su peso se repartía entre los otros ejes, y un dominio opaco podía puntuar más que uno que
  va directo a Microsoft 365.
- **Un ICES visto solo por un token TXT vale 85, no 100.** El token prueba que hubo una
  cuenta, no que el producto filtre hoy. Con otra señal (MX o selector DKIM), 100.
- **La tarjeta se llama "Postura de seguridad del correo"** y dice lo que no mide: la
  eficacia real del filtrado y el factor humano no se ven en el DNS.
- **Letras calibradas.** Se midieron 61 dominios de grandes empresas españolas y europeas
  (`scripts/calibrate.mjs`, la lista no forma parte del repo). Reparto: A+ 0 %, A 20 %,
  B 61 %, C 2 %, D 16 %, F 2 %. Los cortes (95 / 85 / 70 / 55 / 40) ya caían en los huecos
  naturales de la distribución y se mantienen: cortar por percentiles partía grupos con la
  misma postura por diferencias triviales (74 frente a 76 es una clave DKIM de 1024 bits).
  El tope de A+ se deriva ahora de su corte.
- **Recalibración:** un dominio grande con Microsoft 365, de 78 a 82 (B); otro, de 80 a 84 (B); un dominio
  con autenticación perfecta y MX directo a Microsoft 365, de 73 a 76 (B). Los que tienen un
  gateway no cambian (el medido con Proofpoint sigue en 87).

### Añadido

- **"¿Cómo se calcula la nota?"**: un botón junto al desglose abre un apartado con la cuenta
  del dominio analizado ("Suplantación 97 × 60 % + Filtrado entrante 100 × 25 % + Transporte
  25 × 15 % = 86,95"), los puntos de cada regla y por qué, los topes, qué significa cada letra
  y lo que se informa sin puntuar. Los números salen de las constantes del motor, así que no
  se desfasan. En español, inglés y alemán, y se traduce al cambiar de idioma aunque esté
  abierto. Los informes exportados llevan la misma cuenta.
- **Dominios parecidos (typosquatting)**, en segundo plano como el panel de awareness: hasta
  80 variantes (otro TLD, país en el nombre, homoglifos, letras omitidas, cambiadas o
  repetidas, guion). Para cada una se ve si está registrada y si **recibe correo**. Se marcan
  como probablemente propias las que comparten MX o NS con el auditado, o le delegan el SPF
  (`redirect=`) o los informes DMARC. A las demás no se las llama "ajenas": solo no tienen
  un vínculo visible. No puntúa, y sale también en los informes.
- **Superficie de envío**: un hallazgo con los servicios autorizados en el SPF. No puntúa.

### Interno

- `performAnalysis` pasa a `js/analysis.js`, sin dependencias de interfaz, para poder
  ejecutarse en Node. `app.js` lo re-exporta.

## [5.0.0] - 2026-09-24

La nota del anillo deja de medir solo la suplantación y pasa a medir la **protección del
ecosistema de correo** del dominio. Una capa extra de seguridad (Proofpoint, Mimecast,
Hornetsecurity, un ICES…) por fin cuenta, y se dice en la tarjeta.

### ⚠️ Cambio incompatible: la nota mide el ecosistema

- **Tres ejes con peso:** suplantación **60** (sin cambios internos: DMARC 50 / SPF 20 /
  DKIM 20 / informes 10), **filtrado entrante 25** (nuevo) y transporte **15** (sin cambios
  internos). La suplantación sigue mandando: la lección de la v4 era que una suma plana
  hundía a dominios bien autenticados por no tener DNSSEC ni MTA-STS.
- **Filtrado entrante,** lo que se ve en el DNS:
  - SEG en el MX o ICES detectado con confianza media o alta: **100**, "Reforzado".
  - Un gateway con un MX de respaldo que entrega directo al proveedor: **75**, con aviso:
    basta con enviar a ese MX para saltarse el filtro.
  - Todos los MX directos a Microsoft 365, Google u otro proveedor: **50**, "Solo nativo".
    No es cero: Defender for Office 365 y los ICES que trabajan por API no se ven desde
    fuera.
  - MX propio o desconocido: **sin evaluar**. Puede haber un gateway que el DNS no delata,
    y no se resta por lo que no se ve.
  - Sin MX o con Null MX: no aplica, igual que el transporte.
- **Un eje que no cuenta reparte su peso** entre los demás: un dominio sin MX se puntúa
  solo por la suplantación, como en la v4.
- **Los topes pasan a la nota global,** con la misma semántica: sin DMARC en enforcement no
  se pasa de 45 (D), por muy bueno que sea el gateway; sin la suplantación verificada del
  todo, de 94. Con filtrado solo nativo, el máximo posible es 88 (A).
- **Recalibración:** un dominio con Proofpoint y transporte F pasa de 94 a 87 (A). Uno con
  autenticación perfecta, Microsoft 365 nativo y transporte D, de 100 (A+) a 80 (B). Uno con
  Trend Micro, de 94 a 85 (A). Uno sin DMARC en enforcement sigue en 45 (D).

### Añadido

- **Pastilla "Filtrado"** en la tarjeta, junto a Suplantación y Transporte: "Reforzado ·
  Proofpoint" en verde, "Solo nativo · Microsoft 365" en ámbar, "Sin identificar" en gris.
- **Hallazgo "Capa extra de seguridad detectada: Proofpoint (en el MX)"**, también en los
  informes exportados, que suman una línea de filtrado entrante al resumen ejecutivo.
- Aviso cuando un SEG aparece en el SPF, en un token TXT o en DKIM pero no en el MX: no
  consta que filtre la entrada (suele usarse solo para el envío).
- El desglose enseña el peso efectivo de cada eje ("60 % de la nota"), y el motivo de un
  tope sube encima de la rejilla.

### Corregido

- Trend Micro Email Security en regiones fuera de `.com` (`*.tmes.trendmicro.eu`) no se
  reconocía como gateway.

### Calidad

- **El test de integración deja de mezclar casos.** `document` y la URL sobreviven entre
  tests, y despachar `DOMContentLoaded` reactivaba las instancias de `bootstrap.js` de los
  tests anteriores: cada submit lo atendían todas, cada una con su copia de los ajustes, y
  pintaba la que terminara la última. De ahí un fallo intermitente bajo `--coverage`. Ahora
  `bootstrap.js` exporta `init()`, que devuelve un `dispose()`, y el test la llama a mano con
  la URL limpia; en el navegador se sigue invocando en `DOMContentLoaded`. El test del ajuste
  MTA-STS vuelve a comprobar el panel pintado, dos casos nuevos vigilan el aislamiento y
  `bootstrap.dom.test.js` cubre el arranque real en `DOMContentLoaded`. Tests: 528 → **531**.

## [4.0.0] - 2026-09-23

Dos cambios de fondo. El análisis DMARC se adapta a **RFC 9989, 9990 y 9991** (DMARCbis),
publicados en mayo de 2026, que sustituyen a RFC 7489. Y la puntuación se rediseña: la
anterior mezclaba cosas que no se pueden sumar, y daba notas bajas a dominios que un receptor
protege de verdad. La 3.4.0 nunca llegó a publicarse: su contenido está aquí.

### ⚠️ Cambio incompatible: nueva puntuación

La nota deja de ser una suma de todo lo que se ve en el DNS. Ahora contesta a una sola
pregunta: **¿puede alguien poner este dominio en el From de un correo y que llegue?** El
transporte se evalúa aparte.

- **Dos ejes.** El anillo y la letra son la **protección contra suplantación**: DMARC 50,
  SPF 20, DKIM 20 e informes 10. La **seguridad del transporte** (MTA-STS 40, TLS-RPT 15,
  DNSSEC 25 y DANE 20) sale en una pastilla aparte, y solo se evalúa si el dominio recibe
  correo. Un nombre sin MX, o con Null MX, sale como "No aplica".
- **Nivel en vez de postura:** Protegido, Parcial o Suplantable. La postura "Fuerte" exigía un
  gateway detectable, MTA-STS verificado y `-all`: ninguno de los 24 dominios medidos llegaba.
- **Sin enforcement la nota no pasa de 45 (D):** con `p=none` cualquiera suplanta el dominio,
  por bien que esté el resto.
- **A+ exige evidencia completa:** reject en todos los niveles, SPF y DKIM evaluados y al
  máximo, e informes. Lo que no se puede verificar desde fuera no resta, pero limita a A (94).
  El desglose muestra la suma sin topes y dice cuándo y por qué se ha aplicado uno.
- **`~all` vale lo mismo que `-all` si DMARC aplica política** (RFC 9989 §7.1). Sin
  enforcement, `-all` sigue valiendo más.
- **Una clave DKIM revocada** (`p=` vacío) es un hallazgo informativo, no un fallo: retirarla
  así es lo correcto. Si solo aparecen claves revocadas, DKIM queda sin evaluar.
- **Un nombre que no envía correo** (sin MX ni SPF) cubierto por DMARC en enforcement no se
  penaliza por no tener SPF. Se recomienda `v=spf1 -all` y Null MX.
- **BIMI sale de la nota:** es marca, no seguridad. Si el dominio no publica BIMI, se consulta
  el del dominio organizativo, que es lo que hace el receptor.
- **MTA-STS publicado pero no descargado** cuenta como "publicado, sin verificar" (25 de 40),
  no como ausente.

Medido sobre los mismos once dominios, solo por DNS y con los ajustes por defecto:

| Dominio | v3.3.0 | v4.0.0 | Transporte |
|---|---|---|---|
| Dominio A | 54 D (débil) | 45 D · Suplantable | F |
| Dominio B (subdominio, `sp=reject` heredado) | 32 F (débil) | 94 A · Protegido | No aplica |
| Dominio C | 65 C | 93 A · Protegido | F |
| Dominio D | 54 D | 94 A · Protegido | F |
| Dominio E | 60 C | 94 A · Protegido | F |
| Dominio F | 61 C | 93 A · Protegido | F |
| Dominio G | 81 A | 94 A · Protegido | D |
| Dominio H | 73 B | 94 A · Protegido | F |
| Dominio I | 93 A+ | 94 A · Protegido | A |
| Dominio J (`p=none`) | 63 C (débil) | 26 F · Suplantable | A |
| Dominio K | 87 A | 100 A+ · Protegido | D |

El de `p=none` baja aunque su transporte sea ejemplar: su dominio se puede suplantar. El
subdominio sube porque el `sp=reject` del dominio principal lo protege aunque no tenga MX ni
SPF propios.

### DMARCbis: qué política cuenta

Durante la transición conviven receptores de las dos normas: a 23/09/2026, dmarcdkim.com
contabiliza 114 de 4.958 emisores de informes (un 2,3 %) con el formato nuevo. GMX, WEB.DE y
mail.com ya lo usan al 100 %; Google, Microsoft y Yahoo, todavía no. Por eso la nota es
**conservadora**: cuenta la política más débil que aplicaría alguna de las dos generaciones de
receptores.

- **`t=y` (modo prueba, RFC 9989 §4.7):** la política cuenta un nivel menos (reject →
  quarantine, quarantine → none).
- **`pct=0`:** cuenta como la política inferior, que es lo que aplican los receptores RFC 7489
  (§6.6.4). Un pct parcial resta 5 puntos.
- **Subdominios que heredan la política:** se puntúan con `sp` (RFC 9989 §4.10.1), no con `p`.
  En el propio dominio organizativo, `sp=none` resta 12 y `np=none`, 6.
- **quarantine y reject son enforcement** (RFC 9989 §3.2.9): 46 y 50 puntos. §7.4 desaconseja
  reject en dominios cuyos usuarios escriben a listas de correo.
- **Valores de política no válidos** (§4.10.1): el registro cuenta como `p=none`, o sin efecto
  si no hay ningún rua válido. `p=Reject` en mayúsculas, que la ABNF admite, puntúa como reject.
- **Varios registros DMARC en el mismo nombre** se descartan todos (§4.10): no cuentan ni su
  política ni sus `rua`.
- **Informes:** exigen un `rua` válido. No cuentan `rua=dmarc@dominio` sin `mailto:` ni tener
  solo `ruf`. Un destino externo sin autorizar (RFC 9990 §4) resta 4.
- **SPF con `redirect=`:** el `all` efectivo sale del registro de destino (antes, un falso
  "sin all").
- **Varios registros SPF, un include roto, más de dos consultas vacías, más de 10 lookups o un
  mecanismo con errata** (`inlcude:`, `-all;`) son PermError: 0 puntos.
- **MTA-STS en `mode: testing`** deja de ser un error rojo: es un aviso con 15 de 40.
- **DNSSEC:** puntúa solo si la zona valida (flag AD). DANE solo se evalúa si valida la zona
  del dominio, y solo puntúa si también validan los TLSA.

### Añadido

- **DNS Tree Walk (RFC 9989 §4.10) sobre DoH.** `discoverDmarcPolicy()` descubre la política
  aplicable y el dominio organizativo sin Public Suffix List y sin backend. Entiende `psd=n` y
  `psd=y`, y marca la búsqueda como incompleta si un nivel no responde. En un dominio típico
  cuesta una consulta más (`_dmarc.<tld>`), que queda en caché.
- **`js/dmarc.js`**, un módulo puro con la semántica de RFC 9989 y su convivencia con RFC 7489.
- **Etiquetas `t` y `psd`** en el panel y en el informe, más un bloque "Política que se aplica a
  este dominio" que muestra la herencia y lo que aplica cada generación de receptores.
- **Hallazgos nuevos:** `pct` y `ri`/`rf` eliminados, `fo` sin `ruf`, etiquetas desconocidas,
  `psd`, `rua` sin esquema, `p=none` sin `rua` y la nota de §7.4 para reject.
- **MTA-STS comprobado por DNS:** si `mta-sts.<dominio>` no resuelve, la política está rota para
  cualquier MTA. Es un hallazgo de error que se obtiene sin mandar ni una petición al dominio.
- **El MX de Exchange Online con DNSSEC/DANE** (`*.x-v1.mx.microsoft`) se reconoce como
  Microsoft 365; antes salía como "MX externo no identificado".
- **Claves DKIM sin `v=DKIM1`**: esa etiqueta es opcional según RFC 6376 §3.6.1.

### Privacidad

- **Nuevo ajuste "Descargar la política MTA-STS", apagado por defecto.** Esa petición es CORS:
  deja en los registros del dominio auditado la IP del auditor y el `Origin` de la app. Sin ella,
  MTA-STS se comprueba por DNS.
- **Nuevo ajuste "Cargar logotipos BIMI", encendido por defecto.** Una imagen no envía
  `Origin` y la página va sin Referer, así que el servidor del logo (casi siempre una CDN) solo
  ve la IP. Apagado, el logo se carga con un clic.
- **Google DoH con `edns_client_subnet=0.0.0.0/0`:** la red del auditor ya no llega a los DNS
  autoritativos del dominio auditado.
- **`<meta name="referrer" content="no-referrer">`** en la página.

### Corregido

- **Inyección de HTML en el informe exportado** (PDF, Word y Google Docs). `p`, `sp` y `pct` del
  registro DMARC, y la política del resumen, entraban sin escapar, así que un registro con
  marcado (`p=<img src=https://…>`) quedaba insertado en el informe. Hay un test de regresión
  en `render.dom.test.js`, comprobado contra el código anterior: allí falla.
- **Verificación de destinos externos** (RFC 9990 §4): ahora se antepone el dominio donde se
  encontró la política. En los subdominios que la heredaban salía un falso "no autorizado".
- **Heurística de dominio raíz:** una marca de tres letras o menos bajo un ccTLD (como
  `abc.example`) ya no se toma por sufijo público. Provocaba MX propios presentados como
  "externos", DMARC sin heredar y destinos propios "no autorizados".
- **Hospedaje:** un TLSA en un MX de Microsoft 365 ya no cuenta como indicio de servidor propio.
- **Analizador de cabeceras:** `sophosmail.com` hacía pasar por simulación de Sophos Phish Threat
  cualquier correo filtrado por el gateway Sophos Email.
- **Awareness:** usa el árbol SPF del análisis principal, así que su PermError ya no contradice
  al panel SPF. Además, los selectores DKIM de cada vendor se sondean en paralelo.
- **`parseSPF`:** reconoce mecanismos en mayúsculas, `a/24` y `mx//64` (antes desaparecían de la
  tabla) y `exp=`. `redirect=` se ignora si el registro tiene `all`.
- **Contaminación del prototipo** desde un JSON de firmas (`__proto__`).
- **Service worker:** ya no guarda un 404 o un 5xx como página de inicio sin conexión.
- **Panel de MTA-STS:** el cuerpo de la política ya no se escapa dos veces.

### Textos

- Las citas pasan a RFC 9989/9990: herencia (§4.10.1), destinos externos (RFC 9990 §4) y
  registros múltiples (§4.10).
- El texto de `pct` decía que el resto del correo "se entrega sin aplicar la política". Es falso
  también con RFC 7489: ese resto recibe la política inferior.

### Calidad

- Tests: 408 → **528**, con casos de calibración sacados de dominios reales. Cobertura global
  del 91,8 %, con un umbral propio para `js/dmarc.js`.
- La CI pasa a Node 22 y 24: Node 20 dejó de tener soporte en abril de 2026.

## [3.3.0] - 2026-09-17

### Añadido

- **Detección de hospedaje del correo: nube, híbrido u on-premise** (`js/mailHosting.js`).
  La herramienta deducía el "proveedor de correo" del registro MX, pero **el MX es el filtro
  de entrada, no la plataforma de buzón**. Con un SEG delante (Proofpoint, Mimecast,
  Hornetsecurity, IronPort) el MX tapa por completo lo que hay detrás: dos empresas
  pueden tener ambas un gateway en el MX y, sin embargo, una los buzones en Microsoft 365 y
  la otra en su propio centro de datos. El panel de proveedor pasa a mostrar
  tres filas —filtro de entrada, plataforma de buzón y hospedaje— cada una con su evidencia.
- **Consumidor para el `type: 'self'` de `identifyMX`.** Ese valor se calculaba desde
  siempre y no lo leía nadie: cuando el MX pertenecía al propio dominio, `provider` se
  quedaba a `null` y la interfaz decía "proveedor no identificado". El caso on-premise, que
  es el más interesante de detectar, se caía por un agujero del código.
- **Tres sondas DNS nuevas** en `js/api.js`, todas sobre la capa DoH que ya existía —sin
  CORS, sin backend y sin tocar la CSP:
  - `getAutodiscover()` resuelve `autodiscover.<dominio>` conservando el CNAME. Es el mejor
    indicador externo de dónde están los buzones. Distingue "no existe" de "no se pudo
    consultar": un fallo transitorio de DNS no debe leerse jamás como ausencia de registro.
  - `getIpIntel()` perfila una IP con el mapeo IP→ASN de Team Cymru (que se sirve por DNS) y
    su PTR. Cuando una empresa anuncia sus propios rangos, el ASN lleva literalmente su
    nombre.
  - `getDkimSelectorChain()` conserva el CNAME que `getDKIM` descarta. En Microsoft 365 ese
    destino apunta al tenant (`…onmicrosoft.com`) y hasta revela su nombre.
- **`reverseIpForDns()`** generaliza la inversión de IP que hasta ahora solo usaban las RBL.
- **Diccionarios de ASN** (`cloud_asns`, `cdn_asns`, `hoster_asns`), destinos de CNAME de
  plataforma y pesos de las señales, en `js/knowledge.js` (KB 3.1.0).
- **El informe exportado** incluye el hospedaje, con su evidencia y sus salvedades.

### Notas de diseño

- **La clasificación no toca la puntuación.** On-premise no es inseguro per se; penalizarlo
  sería una afirmación que los datos no sostienen, y el mismo error de categoría —confundir
  infraestructura con control de seguridad— que este cambio viene a corregir.
- **`undetermined` es un resultado de primera clase.** Un dominio sin señales suficientes se
  presenta como "no determinable con DNS público", sin insignia y sin porcentaje: un "0%"
  junto a "no determinable" sugeriría una medición donde no hay ninguna.
- **Varias señales pesan por debajo del umbral a propósito**, para que no puedan decidir
  solas. El ASN de Microsoft cubre Exchange Online y también las máquinas Azure donde
  alguien corre su propio Exchange; un MX del propio dominio puede ser un CNAME a un hosting.
- **Tres técnicas descartadas**, documentadas en el módulo para que no se reintroduzcan:
  sondear `<dominio>.mail.protection.outlook.com` (falso positivo sistemático: devuelve
  NOERROR para dominios de Google Workspace); leer la ausencia de `autodiscover` como
  indicio de on-premise (es un protocolo de Microsoft, Workspace no lo publica nunca); y
  leer los literales `ip4:` del SPF como indicio de buzones locales (hablan del relé de
  salida: se midió un dominio con 17 rangos propios y los buzones en M365).

### Corregido

- **El panel de proveedor decía "no identificado" con un gateway delante.** La fila del
  filtro de entrada ahora muestra el SEG que el MX confirma, en vez de dejar en blanco una
  pregunta que sí tenía respuesta.

### Verificación

Las reglas se calibraron contra medidas en vivo y los tests unitarios usan esas medidas
como fixtures, con nombres ficticios: cuatro en la nube (uno en Microsoft 365 y tres en
Workspace), dos híbridos (con tenant), dos on-premise y uno no determinable.

## [3.2.0] - 2026-09-05

### Añadido

- **Alemán como tercer idioma de la interfaz.** Las 472 claves del diccionario traducidas
  (`de` en `js/i18n.js`), no un subconjunto: hallazgos de la puntuación, tooltips de SPF y
  DMARC, panel de concienciación, visor de informes RUA, ajustes, modales y el informe
  exportado. El selector de la cabecera pasa a tres entradas (ES / EN / DE) con la bandera
  alemana como SVG propio, igual que las otras dos: sin peticiones a terceros.
- **Test de paridad del diccionario** (`js/i18n.test.js`). El README ya afirmaba que existía
  y no era cierto. Con dos idiomas una clave que faltase pasaba desapercibida —deja el hueco
  en blanco, no rompe nada—; con tres, el descuido es cuestión de tiempo. Verifica que los
  tres idiomas tengan el mismo juego de claves, ninguna cadena vacía, los mismos marcadores
  de posición (`{policy}`, `{n}`, `{selectors}`…) y las mismas categorías.

### Cambiado

- **El locale de fechas y horas se resuelve en `lang.js`**, no con un ternario `es/en`
  repetido en `export.js` y `summaryPanel.js`. Con un tercer idioma ese ternario habría
  dado formato estadounidense a los informes en alemán. Ahora `getLocale()` mapea
  `es→es-ES`, `en→en-US`, `de→de-DE`.
- **`getLanguage()` valida el idioma guardado** contra `SUPPORTED_LANGS` y cae a español si
  encuentra otra cosa. Antes, un valor inesperado en `localStorage` dejaba la interfaz sin
  traducir en lugar de degradar a un idioma válido.
- **La bandera del botón se resuelve por mapa** (`FLAG_SVG[lang]`) en vez de un `if/else`
  que asumía dos idiomas y habría enseñado la del Reino Unido al elegir alemán.

### Notas

- Quedan fuera tres cadenas que tampoco están en inglés y que no vienen del diccionario:
  las notas de los *fingerprints* de concienciación y algún nombre de servicio de la base
  de conocimiento (ambos en español en sus ficheros de datos) y el mensaje de error del
  descargador de MTA-STS (en inglés en el código).

## [3.1.1] - 2026-08-28

### Cambiado

- **El desglose de la puntuación viene desplegado.** La nota sola no dice nada accionable;
  el desglose por categorías es lo que lo explica, así que tenerlo detrás
  de un clic lo escondía justo a quien lo necesita. La flecha ahora sirve para **ocultarlo**,
  y la etiqueta alterna entre "Ocultar desglose" y "Ver desglose". El cambio de etiqueta se
  hace moviendo el `data-i18n`, no solo el texto: así un cambio de idioma la retraduce en el
  estado en el que esté en vez de restaurar la cadena del HTML.
- **Modal del selector DKIM, reescrito.** Decía *"solo pídele: «Por favor,
  envíame un correo de prueba desde tu cuenta corporativa»"*. A un tercero no se le pide
  un correo porque sí. Ahora parte de lo que ya se tiene: *"Si esa organización te
  ha enviado algún correo alguna vez —una respuesta, una convocatoria de reunión, un hilo
  cualquiera—, ya tienes el dato en tu bandeja"*. El apartado pasa a llamarse
  **"El truco del Email"**.

### Eliminado

- **El "truco" de preguntar al departamento de TI** del dominio auditado qué selectores DKIM tiene
  activos. Auditando desde fuera, esa pregunta no se puede hacer.
- **El párrafo del "superpoder de emergencia"** (el ejemplo del selector `envios2026`).
  Describía un escenario con acceso al dominio, que no es el uso real de la herramienta.

## [3.1.0] - 2026-08-28

Esta versión parte de una auditoría real y de una constatación sobre
cómo se usa la herramienta: se audita el dominio de un TERCERO.
Nunca se va a tener acceso privilegiado a ese dominio ni un correo suyo.

### Añadido

- **Límite de concurrencia en la capa DNS (6 consultas simultáneas).** Un análisis dispara
  ~116 consultas DoH y salían en picos de **42 a la vez**. Los servidores autoritativos
  pequeños responden SERVFAIL a una parte *aleatoria* de esa ráfaga, y el resolver público
  lo reenvía: la consulta se perdía aunque el registro existiera. Medido en
  una zona alojada en `worldnic.com`, donde el subconjunto que fallaba cambiaba en
  cada pasada. Contra la intuición, **el análisis salió más rápido**: la ventana de
  consultas DoH baja de **3095 ms a 782 ms**, porque cada SERVFAIL costaba antes una cadena
  completa de tres resolvers. `google.com` mantiene su nota (81) y su número de consultas.
- **Un reintento ante SERVFAIL**, con 300 ms de espera. Solo ante SERVFAIL (RCODE 2), que
  es un "no he podido" transitorio. **REFUSED (RCODE 5) no se reintenta**: es una negativa
  deliberada — política, RPZ, o una DNSBL que rechaza las consultas que le llegan vía
  resolver público, caso habitual en `checkRBL` — y volver a preguntar da lo mismo.
  Tampoco se reintenta un fallo de red (el problema es local) ni con resolver propio.
- **Corte por zona ya demostrada caída.** Si el reintento de una zona también falla, el
  resto de sus nombres se rinde a la primera durante 30 s. Sin esto, un dominio con el DNS
  roto se llevaba **+5,1 s** de reloj: el detector de awareness sondea 17 selectores DKIM
  *en serie* y cada uno pagaba su espera.
- **Estado del sondeo en el detector de awareness** (`dnsIncomplete`, `dnsFailedQueries`),
  con aviso en el panel y en el informe exportado.

### Corregido

- **El selector DKIM se veía con su ajuste apagado.** `applyToolVisibility()` ponía
  `el.hidden = true` correctamente, pero el atributo `hidden` solo trae un `display:none`
  de la hoja del navegador y `.dkim-toggle-container { display: flex }` lo pisaba (misma
  especificidad, más abajo en el fichero). Se añade `[hidden] { display: none !important }`.
  Solo afectaba a esta herramienta: `rua-section` y `awareness-header-tool` no declaran
  `display`. El test que ya existía no lo detectó porque jsdom no aplica la hoja de
  estilos: comprobaba `el.hidden === true`, que siempre fue cierto.
- **Un SERVFAIL en el detector de awareness era un falso negativo silencioso.** `_doh()`
  capturaba el error y devolvía `{ Answer: [] }`, indistinguible de "consultado y no hay
  nada": un dominio con el DNS caído salía como "no usa ninguna plataforma de awareness".
  Ese falso negativo se toma por una respuesta.
- **El panel pedía algo imposible en una auditoría de terceros.** Decía *"Para confirmarlo
  hace falta una cabecera de un correo de simulación recibido"* y *"Pega las cabeceras de
  un correo de simulación abajo"*. Nunca se va a tener un correo de simulación de un
  tercero. Peor: el segundo mensaje se emitía **incondicionalmente**, también con el
  analizador de cabeceras apagado (lo está por defecto, así que señalaba a un panel
  invisible) y **también en el PDF exportado**, donde no existe ningún "abajo". Ahora el
  texto enuncia el techo real del DNS —de Microsoft AST no puede deducirse *ni su presencia
  ni su ausencia*— y la mención al analizador solo aparece si esa herramienta está activada;
  en el PDF, nunca.
- **El badge de awareness se contradecía a sí mismo:** rotulaba "Sin evidencia DNS" mientras
  listaba señales indirectas justo debajo. Pasa a cuatro estados reales (detectados /
  señales indirectas / sondeo incompleto / sin evidencia) y deja de llevar los idiomas
  incrustados en el renderizador.

### Cambiado

- **El mensaje de selectores DKIM sin comprobar.** Era *"Errores de red en selectores:
  smg2, mail, mimecast20190707, …"* — una lista de nombres crudos, en rojo de error, que no
  decía ni qué había pasado ni qué hacer, y que describía un "no evaluable" como si fuera un
  fallo del dominio. Ahora se enuncia agregado ("N de M sin comprobar"), distingue la causa
  (**SERVFAIL de la zona auditada** vs. **fallo de red nuestro**), va en ámbar y los nombres
  quedan en un desplegable.
- **El SERVFAIL de la zona pasa a ser un hallazgo del informe.** Que los NS autoritativos de
  un dominio fallen bajo carga afecta a su entregabilidad y a cualquier comprobación
  automática que le haga un tercero: es un dato sobre ese dominio, no ruido de la
  herramienta. **No toca la nota** — la muestra depende de nuestra propia ráfaga de
  consultas, así que penalizar por ella no sería defendible.

### Notas

- Tests: 308 → **326**. Entre ellos, dos de regresión de *deadlock* del semáforo
  (recursión del árbol SPF y sondas void A→AAAA encadenadas), verificados rompiendo el
  invariante a propósito: sin el arreglo se cuelgan y saltan por timeout. Cobertura 89,1 %.

## [3.0.1] - 2026-08-28

### Corregido

- **Se veían etiquetas HTML como texto** en las notas del detector de awareness y en el panel
  de DNS Avanzado (`…apunte a infra del vendor.</li><li>Solo…`). Al convertir los paneles al
  helper `html``​` en 3.0.0 se transformaron los fragmentos exteriores, pero los que quedaban
  **anidados** como plantilla plana siguen devolviendo un string y el helper los escapa.
  Afectaba a más sitios de los visibles a simple vista: en DNS Avanzado se interpolaban cuatro
  acumuladores enteros (TLS-RPT, proveedor DNS, SRV y DANE), así que esos bloques se veían
  como marcado completo.
- **Inyección de HTML en el panel de awareness.** Aquella misma conversión borró los
  `escapeHtml()` del bloque, y `buildAwarenessCard` —que no llegó a convertirse— se quedó sin
  escapar nada. Interpola valores del DNS del dominio auditado, incluido el contenido crudo de
  un registro TXT vía la evidencia `generic_dkim_probe`. El CSP frenaba la ejecución de script,
  pero no la inyección de marcado. La función pasa entera a `html``​`.
- **Falso «destino externo no autorizado» en DMARC.** El RFC 7489 §7.1 exige verificar el
  destino de `rua`/`ruf` solo cuando difiere el **dominio organizativo**; la implementación
  comparaba cadenas exactas, así que a quien manda los informes a un subdominio propio
  (`amazon.com` → `dmarc.amazon.com`) le salía un error rojo diciendo que sus informes se
  descartarían, más una penalización. `extractRootDomain()` se traslada de `analyzer.js` a
  `utils.js` —es una utilidad de nombres de dominio, no lógica de análisis— y se re-exporta
  para no romper imports.

  *Alcance medido* sobre 40 dominios reales (grandes empresas de tecnología, banca y energía):
  afectaba a **2 de los 39** que publican informes. La mayoría de las
  organizaciones grandes usa un procesador externo (Agari, Proofpoint, dmarcian, Valimail,
  Redsift, Cisco…), que sí requiere autorización — y **24 de 25** la publican correctamente,
  así que el error rojo solo salta ya donde debe. El caso restante se comprobó a mano: el dominio de destino existe pero no publica el
  registro, así que sus informes se descartan de verdad. Es un hallazgo legítimo.
- **DANE dejaba de castigarse dos veces.** DANE (RFC 7672) se apoya en DNSSEC: sin la zona
  firmada no es desplegable, así que restar 7 puntos a un dominio que ya pierde 8 por no tener
  DNSSEC cobraba dos veces la misma carencia (15 de los 25 de Transporte). Pasa a «no
  evaluable» y sale del denominador; con DNSSEC activo se sigue exigiendo.

  *Alcance medido* sobre la misma muestra: **34 de 40 dominios (85%)** no tienen la zona
  firmada, así que todos perdían esos 7 puntos por algo que no podían desplegar. Al salir del
  denominador, la nota de cualquiera de ellos sube en torno a un 7% relativo (un 60 pasa a 65,
  un 70 a 75). Es, con diferencia, la corrección de mayor alcance de esta versión.

### Calidad

- Nuevo `escaping.dom.test.js`: renderiza cada panel y comprueba las dos caras de la misma
  moneda —ninguna etiqueta visible como texto con datos limpios, ningún elemento ni manejador
  inyectado con datos que traen marcado—. Verificado que falla si se reintroduce cualquiera de
  los dos fallos. 307 tests en total.

> Efecto medido en `amazon.com`: **56/D → 67/C**, sin errores rojos. Lo que le sigue bajando la
> nota está comprobado por DNS y es correcto: `p=quarantine` en vez de `reject`, sin MTA-STS,
> sin DNSSEC, sin TLS-RPT y clave DKIM de 1024 bits. Los pesos de las categorías no se tocan.

## [3.0.0] - 2026-08-27

### ⚠️ Cambio incompatible: nueva puntuación

El modelo aditivo anterior saturaba: SPF + DMARC `reject` + DKIM ya sumaban 95/100, así que
MTA-STS, DNSSEC, DANE y BIMI no movían la nota y un dominio sin transporte endurecido salía
A+. **Las notas de v3 no son comparables con las de v2.x.**

- Tres categorías con presupuesto propio: **Autenticación 60** (SPF 22 / DMARC 23 / DKIM 15),
  **Transporte 25** (MTA-STS 10 / DNSSEC 8 / DANE 7) e **Higiene 15** (informes DMARC 8 /
  TLS-RPT 4 / BIMI 3).
- El grado está **acotado por el ratio de Autenticación**: DNSSEC, DANE o BIMI ya no
  compensan un dominio suplantable. Con `p=none` o un PermError de SPF no se llega a A.
- Los controles **no evaluables** (DKIM no detectado por selectores comunes, SPF/DMARC sin
  resolver, política MTA-STS inalcanzable por CORS, BIMI declinado) **salen del denominador**
  en vez de contar como cero: se mantiene la regla de que la ausencia de DKIM no penaliza.
- Un control roto sí resta dentro de su categoría (una política inválida puntúa peor que su
  ausencia), pero ninguna categoría baja de 0 ni ningún check supera su presupuesto.
- `scoreCard.breakdown` alimenta el nuevo panel de desglose de la interfaz.

### Motor de análisis
- **SPF**: PermError cuando el destino de un `include`/`redirect` no publica SPF (fallo
  silencioso y frecuente); contaje de **void lookups** (RFC 7208 §4.6.4); mecanismos
  inalcanzables tras `all`; varios `all`; aviso de registro >255 caracteres.
- **MTA-STS**: se contrasta la lista `mx:` de la política con los MX reales (comodín de una
  etiqueta, RFC 8461 §4.1). Una política que no se puede descargar pasa a ser *no evaluable*
  en vez de penalizar como inválida — también en el panel.
- **TLS-RPT**: se valida que los destinos `rua` sean `mailto:` o `https:` (RFC 8460).
- **BIMI**: parseo por etiquetas — certificado **VMC/CMC** (`a=`), declinación explícita
  (`l=` vacío) y aviso si la URL no es HTTPS. El logotipo avisa si no se puede cargar.
- **DKIM**: soporte **Ed25519** (RFC 8463). El umbral de "clave débil <1024 bits" ya solo
  aplica a RSA; antes una Ed25519 se habría marcado como débil. El campo admite varios
  selectores separados por coma.
- **DMARC**: `np` (DMARCbis), `pct` marcado como obsoleto, `fo`/`ri` informativos y aviso
  con más de dos destinos `rua`.

### Nuevo
- **Herramientas avanzadas apagadas por defecto**, con una casilla por herramienta en
  Ajustes: el visor de informes DMARC, el selector DKIM y el analizador de cabeceras exigen
  algo que solo tiene quien administra el correo del dominio (los informes agregados, el
  nombre del selector, una muestra de correo). Se activan y aparecen al instante, sin
  recargar. Un deep-link `?dkim=` se sigue honrando aunque el campo esté oculto.
- **Visor de informes agregados DMARC (RUA)**: arrastra un `.xml`, `.xml.gz` o `.zip` y
  obtén remitentes por IP, volumen y tasas de paso SPF/DKIM/DMARC. Descompresión y parseo
  100% en el navegador, sin red (ni siquiera PTR sobre las IPs).
- **Panel de ajustes**: resolver DoH elegible (Google / Cloudflare / Quad9 / propio, sin
  respaldo público si es propio), proxy CORS público **opt-in y apagado por defecto**,
  refresco forzado que salta la caché de 5 minutos y URL de firmas de awareness.
- **Desglose de la puntuación** por categoría y control, con marca de *no evaluable*.
- **PWA**: manifest e `sw.js` que cachea el app shell. El tráfico externo (DoH, CT logs,
  MTA-STS) **nunca** se cachea: un análisis servido de caché daría un diagnóstico viejo.

### Corregido
- **`google.com` aparecía usando «Cisco Secure Email».** El disparador era el token TXT
  `cisco-ci-domain-verification`, que es la verificación de dominio de **Webex Control Hub**
  («CI» = Common Identity): prueba que alguien dio de alta el dominio en una organización de
  Webex y la propia documentación de Cisco dice que se puede borrar del DNS una vez
  verificado. No dice nada del correo — el MX de Google es suyo. Pasa a categoría
  informativa, sigue visible entre los tokens TXT. Igual con `spycloud-domain-verification`
  (monitorización de credenciales, no un filtro de correo). Regla nueva en el diccionario: un
  token solo es `seg`/`ices` si el producto que verifica es de seguridad de CORREO.
- **Las sospechas de awareness llegaban a confianza «alta» sin una sola prueba.** El score
  era un noisy-OR de todas las señales, así que tres indirectas (0,5 · 0,4 · 0,3) daban 0,79
  → badge «alta», con el aviso de «no confirmado» justo debajo contradiciéndolo. Ahora, sin
  evidencia directa el score se acota a 0,4 («baja»), Certificate Transparency deja de sumar
  y esos vendors salen de `detectedVendors` a una lista `indirectSignals` aparte, que la UI y
  el informe pintan como «señales indirectas (no concluyentes)».
- **Falso positivo sistemático de SEG**: cualquier MX cuyo dominio raíz no coincidiera con
  el analizado se anunciaba como capa de seguridad, con el dominio como "nombre de
  producto" (acme.com → «acmegroup.net», empresa.es → «empresa.com»). Los SEG reales los reconoce el diccionario antes de llegar a ese
  atajo, así que no aportaba ninguna detección: solo afirmaciones insostenibles. Ahora
  esos MX se presentan como **«MX externo no identificado»**, con la pista de si comparte
  nombre de marca con el dominio (probable infraestructura propia) y un botón para
  añadirlo al diccionario.
- El diccionario acepta entradas propias también en la lista **MX** (antes todo iba a la
  de includes SPF, que no se consulta para el correo entrante), con las categorías
  filtradas por lista: a un MX solo se le puede asignar proveedor, SEG o ICES.
- Guardar en el diccionario reventaba si el `<select>` no tenía una opción coincidente.
- La **ausencia** de SEG/ICES ya no fuerza la postura a «débil»: los ICES modernos son
  API-based y no dejan rastro en DNS (punto ciego documentado de la herramienta).
- El service worker servía módulos de caché mientras traía otros de red, y tras un
  despliegue podía mezclar versiones y romper la app. El HTML, el CSS y los `.js` van
  ahora a red primero, con la caché como respaldo sin conexión.
- Los análisis obsoletos ya no pisan al vigente: `runAnalysis` usa un token de ejecución y
  deshabilita el botón mientras trabaja.
- El deep-link se construye con `URLSearchParams` (antes interpolaba dominio y selector sin
  escapar) y el selector DKIM se valida.
- Un `data-tooltip` vacío dejaba visible el tooltip del elemento anterior.

### Privacidad y accesibilidad
- Tipografías **autoalojadas** (92 KB, subsets latin): ninguna petición a Google Fonts.
- **CSP** declarada en `index.html` con `default-src 'self'`, `script-src 'self'`,
  `base-uri 'none'` y `form-action 'none'`. `connect-src` enumera los servicios usados
  y admite además `https:`: la política MTA-STS vive en `mta-sts.<dominio-auditado>`, un
  host que solo se conoce en ejecución y que CSP no puede expresar con comodín.
- Tooltips accesibles: aparecen al enfocar, se cierran con Escape y usan `role="tooltip"`
  con `aria-describedby`. Sus disparadores son enfocables.
- Etiquetas (`sr-only`) para los campos de dominio y selector DKIM; el `aria-label` de la
  región de resultados se traduce.
- Favicon, `meta description` y tarjetas Open Graph/Twitter.

### Arquitectura, calidad y CI
- `js/bootstrap.js` separa el cableado del DOM de la orquestación; `ui.js` pasa de 1088 a
  ~205 líneas y los paneles viven en `js/ui/` (10 módulos).
- Todo el HTML dinámico se construye con el tagged template `html``` (auto-escapado), con
  una **regla ESLint** que prohíbe asignar a `innerHTML` plantillas o concatenaciones crudas.
  Los estilos en línea de la UI pasan a clases.
- `knowledge.js` declara `KB_VERSION`/`KB_UPDATED_AT` y hay tests de esquema de las firmas.
- Nuevo `integration.dom.test.js`: monta `index.html` en jsdom con DoH simulado y recorre el
  flujo completo. Cobertura global 78% → **88%** (`app.js` 36% → 93%); umbrales elevados.
- `pages.yml` publicaba solo `index.html`, `css/*.css` y `js/*.js`: ahora incluye `js/ui/`,
  las fuentes, el manifest, el service worker y el icono, y falla si falta algo del shell.

## [2.6.2] - 2026-07-07

### UI / Accesibilidad
- `role`/`aria-live` en las secciones asíncronas (carga, error, resultados) para
  que los lectores de pantalla anuncien el progreso.
- Los ejemplos de dominio pasan de `<span>` a `<button>` (foco por teclado y
  `:focus-visible`).
- `<html lang>` se sincroniza con el idioma activo.
- Modales con `role="dialog"`, `aria-modal`, cierre con Escape y trampa de foco.
- `--text-muted` aclarado a ratio de contraste ≥ 4.5:1 (WCAG AA).

### Testing / CI / higiene
- ESLint ahora extiende `@eslint/js` recommended (caza `no-dupe-keys`,
  `no-unreachable`, `no-empty`, etc.) y usa el paquete `globals` en vez de una
  lista manual de globales.
- `npm run lint` es bloqueante (`--max-warnings=0`).
- CI: `npm ci` (en vez de `npm install`), caché de npm, matriz Node 20/22 y
  cobertura con umbrales bloqueantes.
- Umbrales de cobertura en `vitest.config.js` (global + por módulo maduro).
- Eliminado `playwright` de devDependencies (no se usaba).
- Añadido `LICENSE` (MIT) y campo `license` en `package.json`.

## [2.6.1] - 2026-07-07

### Exportación y arquitectura
- El informe incluye ahora DNSSEC, DANE/TLSA, SRV, árbol de lookups SPF y
  autorización de destinos DMARC externos (RFC 7489 §7.1).
- PDF unificado: `exportToPDF` imprime el mismo `generateReportHTML()` en un
  iframe oculto, en vez de `window.print()` de la vista viva.
- Traducidas las cadenas del informe que quedaban fijas en inglés; corregido el
  plural «1 detectados» → «1 detectado».
- Banner del informe con color sólido de reserva (Word no soporta gradientes).
- Estado global extraído a `state.js`, rompiendo el ciclo `app.js ↔ export.js`.

## [2.6.0] - 2026-07-07

### Motor DNS (robustez y precisión)
- Degradación resiliente: la fase 1 usa `Promise.allSettled`; solo aborta si
  fallan a la vez MX y el TXT del ápex. SPF/DMARC no resueltos se marcan «no
  disponible» en vez de penalizarse como ausentes.
- Árbol de lookups SPF: resuelve cada nivel en paralelo, cuenta los mecanismos
  con máscara CIDR (`a/24`, `mx/24`) y distingue bucle real de include repetido.
- MTA-STS: no sigue redirects (RFC 8461 §3.3) y usa el código HTTP real del
  proxy.
- Deduplicación de consultas DoH en vuelo.
- Parseo TXT multi-string unificado (`extractTxtValue`) en DKIM/BIMI/awareness.

## [2.5.3] - 2026-07-07

### Robustez
- Herencia DMARC del dominio organizativo (RFC 7489 §6.6.3) para subdominios.
- Reconocimiento de Null MX (RFC 7505).
- FQDN con punto final (`example.com.`) ya no se rechaza.
- La hora del escaneo se fija una vez y no se recalcula al re-renderizar/exportar.

## [2.5.2] - 2026-07-07

### Seguridad
- Corregido XSS por clic en la tabla SPF (onclick inline → `data-` + listener).
- `queryDNS` valida el `Status` DoH: SERVFAIL/REFUSED ya no se reportan como
  «sin registros» ni se cachean.
- RBL: el estado inconcluso se propaga en vez de mostrarse como «Limpio».
- Nuevo workflow de despliegue a GitHub Pages con gate de lint+tests; deja de
  publicarse `graphify-out/` (contenía rutas locales).

## [2.5.1] y anteriores

Ver el historial en `README.md`.
