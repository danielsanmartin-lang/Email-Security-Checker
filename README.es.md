# 🛡️ Email-Security-Checker

[English](README.md) · **Español**

Auditoría de Seguridad de Correo

Una herramienta web de ciberseguridad diseñada para auditar la infraestructura de correo electrónico, analizar registros DNS y detectar pasarelas de seguridad (SEGs), soluciones ICES y **plataformas de Security Awareness / Phishing Simulation**.

🚀 **[PROBAR LA APLICACIÓN](https://danielsanmartin-lang.github.io/Email-Security-Checker/)**

---

## 💡 Características principales

* **Análisis DNS en tiempo real:** Consulta registros MX, SPF, DMARC, DKIM, BIMI, MTA-STS, TLS-RPT, NS y **DNSSEC** directamente desde el navegador vía DNS-over-HTTPS.
* **Identificación de Proveedores (SEGs/ICES):** Base de conocimiento local con más de 50 firmas de servicios de correo (Microsoft 365, Google Workspace, Proofpoint, Mimecast, etc.).
* **Hospedaje del correo — nube, híbrido u on-premise:** El MX identifica quién **filtra** el correo entrante, no dónde **viven** los buzones: con un gateway delante (Proofpoint, Mimecast, Hornetsecurity…) las dos respuestas son distintas. Un eje aparte resuelve la segunda pregunta a partir de `autodiscover`, el CNAME de DKIM (que revela el tenant de Microsoft 365), el mapeo IP→ASN de Team Cymru —cuando una empresa anuncia sus propios rangos, el ASN lleva literalmente su nombre—, el **tenant de Microsoft Entra** (descubrimiento OIDC público: ID y región, aunque haya un gateway delante; solo corrobora, nunca decide) y los nombres de correo propios (`owa.`, `webmail.`…) que aparecen en **certificados públicos**. Cada veredicto va con su evidencia y su nivel de confianza, y **"no determinable" es un resultado de primera clase**: se dice cuando el DNS público no da para más, en vez de conjeturar. No afecta a la puntuación: on-premise no es inseguro per se.
* **Awareness-Vendor Detector:** Módulo dedicado que detecta plataformas de concienciación de seguridad y simulación de phishing (KnowBe4, Proofpoint SAT, Cofense, Hoxhunt, Barracuda PhishLine, etc.) a partir de señales DNS, con score de confianza y evidencia estructurada. Distingue **"tiene el gateway del vendor"** de **"usa el módulo de awareness"** (confirmación de producto), y se enriquece con dos fuentes de Certificate Transparency (crt.sh + Certspotter).
* **Análisis por cabeceras de correo:** Pega las cabeceras de un correo de simulación recibido y la herramienta detecta el vendor con **alta confianza** por dominios de envío y X-headers propietarias (`X-PHISHTEST`, `X-Gophish-*`, `simulator.office.com`…). Cubre **Microsoft Attack Simulation Training**, que no deja rastro en DNS. 100% local.
* **Evaluación de Seguridad:** nota de **protección contra suplantación** (A+ a F, 0–100) con un nivel —Protegido, Parcial o Suplantable— y, aparte, la nota de **seguridad del transporte** (o "No aplica" si el dominio no recibe correo).
* **Análisis profundo de autenticación:**
  - **DMARC (RFC 9989/9990, DMARCbis)**: política **efectiva** —la que aplica cada generación de receptores durante la transición—, **modo prueba (`t=y`)**, `pct` (eliminado en RFC 9989, pero aún vigente en receptores RFC 7489), subdominios (`sp`) e **inexistentes (`np`)**, `psd`, **enforcement** en el sentido de RFC 9989 §3.2.9, valores no válidos (que convierten el registro en `p=none`), destinos `rua` sin `mailto:`, alineación (`adkim`/`aspf`) y **autorización de destinos de informe externos** (`_report._dmarc`, RFC 9990 §4).
  - **DKIM**: validación de la **fuerza de la clave** (RSA y **Ed25519**, RFC 8463), claves **revocadas** (`p=` vacío) y **modo de prueba** (`t=y`). Admite varios selectores separados por coma. La ausencia de DKIM no penaliza (detección *best-effort* por selectores comunes).
  - **SPF**: **PermError por `include`/`redirect` cuyo destino no publica SPF** (el fallo silencioso más común), contaje de **void lookups** (RFC 7208 §4.6.4), mecanismos inalcanzables tras `all`, varios `all`, longitud >255 caracteres, ausencia de `all` y uso de `ptr`.
  - **MTA-STS**: **cobertura de los MX reales por la lista `mx:` de la política** (RFC 8461 §4.1, el fallo que rompe la entrega tras un cambio de proveedor), validación de `max_age`, modo `testing` (válido, pero no se aplica) y comprobación **solo por DNS** de que `mta-sts.<dominio>` existe.
  - **TLS-RPT**: validación de que los destinos `rua` son `mailto:` o `https:` (RFC 8460).
  - **BIMI**: certificado **VMC/CMC** (`a=`), declinación explícita (`l=` vacío), aviso si la URL no es HTTPS y **herencia del dominio organizativo** cuando el subdominio no publica el suyo. Es informativo: no puntúa.
  - **MTA-STS**: validación de `max_age` (presencia y valor recomendado, RFC 8461).
  - **DNSSEC**: detección de zona firmada (DNSKEY + flag `AD`) que protege la integridad de SPF/DMARC/DKIM.
* **Reputación y Listas Negras (RBL):** Verificación en tiempo real de IPs de servidores MX contra listas globales, con interpretación de los códigos de respuesta (`listado` / `limpio` / `no concluyente`) y aviso *best-effort* — muchas DNSBL rechazan consultas vía resolvers DoH públicos.
* **Exportaciones:** Informes en Google Docs, Word (.doc), PDF, Markdown y JSON con score, hallazgos, pila tecnológica, RDAP del dominio, herramientas DMARC, SPF tree, DMARC detallado, **DNSSEC, DANE, SRV y autorización DMARC externa**. Los formatos comparten una única fuente de contenido (el PDF se genera del mismo informe que Word/Docs).
* **Plan de remediación opcional (opt-in):** desactivado por defecto en Ajustes. Al activarlo muestra los registros DNS y el fichero MTA-STS propuestos en la propia interfaz (con copia por propuesta) y añade el anexo de corrección a los informes exportados (escalera DMARC hasta `reject`, autorización externa, SPF corregido/aplanado, MTA-STS y TLS-RPT). Lo que es un ejemplo va marcado como tal.
* **Pila tecnológica consolidada (Tech Stack):** agrupa y deduplica en 6 áreas de negocio (*Seguridad de correo*, *Plataforma de correo*, *Identidad y seguridad*, *Colaboración*, *CRM / Marketing* y *Cloud / Infraestructura*) los proveedores detectados por MX, SPF, TXT, DMARC RUA, TLS-RPT, SSO/IdP, NS y Awareness, indicando la señal de origen de cada uno y evitando duplicar SEGs fuera de ruta.
* **Contexto RDAP del dominio y herramientas DMARC:** el resumen muestra el registrador, si es corporativo de protección de marca (MarkMonitor, CSC, Com Laude, SafeNames, Ascio…), la antigüedad/caducidad del dominio y las herramientas dedicadas de gestión DMARC detectadas en `rua`/`ruf`/SPF.
* **MX especiales:** reconoce **Amazon SES Mail Manager** (`*.mail-manager-smtp.*`, con insignia **`FIPS`** cuando aplica) y los **MX de verificación no enrutables** (`*.msv1.invalid`, `pamx1.hotmail.com`, `*.invalid`) para no disparar falsos avisos de bypass, DANE, RBL o cobertura MTA-STS.
* **Motor DNS resiliente y rápido:** cada consulta espera solo a lo que necesita (no hay etapas), con una **cola con prioridad, tope por zona y cancelación** (lanzar otro dominio cancela lo que el anterior tenía en cola) y corte tras dos SERVFAIL. Consultas con **degradación elegante** (un fallo transitorio no tumba el análisis completo), **validación del `Status` DoH** (distingue SERVFAIL/REFUSED de "sin registros"), **DNS Tree Walk de RFC 9989 §4.10** para descubrir la política y el dominio organizativo (sin Public Suffix List y sin backend), reconocimiento de **Null MX** (RFC 7505), contaje correcto de lookups SPF con máscara CIDR y deduplicación de consultas en vuelo.
* **Validación de entrada y errores claros:** Normalización de dominios **IDN → punycode**, tolerancia a FQDN con punto final, validación de formato y mensajes de error diferenciados (dominio inexistente / sin conexión / **problema de resolución DNS** / formato inválido).
* **Multilingüe y accesible:** Interfaz completa en Español, Inglés y Alemán con persistencia por `localStorage`, `<html lang>` y `aria-label` sincronizados, regiones `aria-live`, etiquetas de formulario para lector de pantalla, **tooltips accesibles por teclado** (foco, Escape, `aria-describedby`), modales con trampa de foco y contraste WCAG AA.
* **Render progresivo:** Los resultados principales se muestran de inmediato; awareness, dominios parecidos, subdominios con correo y el refinado del hospedaje (que dependen de los logs CT o de muchas consultas) se rellenan al terminar, sin bloquear la vista.

* **Postura de seguridad del correo (v5):** el anillo mide lo que se ve del correo del dominio desde fuera, en tres ejes con peso: **suplantación 60** (DMARC efectivo 50 / SPF 20 / DKIM 20 / informes 10), **filtrado entrante 25** (SEG en el MX o ICES: 100; ICES solo por token TXT: 85; gateway con un MX que lo salta: 75; solo nativo o MX sin identificar: 65) y **transporte 15** (MTA-STS 40 / TLS-RPT 15 / DNSSEC 25 / DANE 20). Cada eje tiene su pastilla en la tarjeta ("Filtrado: Reforzado · Proofpoint"). Un eje que no aplica (sin MX) sale de la media y los demás se reparten su peso. Sin DMARC en enforcement la nota no pasa de 45 (D), y A+ exige la suplantación verificada del todo. Las letras están **calibradas con 61 dominios de grandes empresas** (`scripts/calibrate.mjs`), y la tarjeta dice dónde queda la letra frente a esa muestra ("Mejor que el 20 % de una muestra de 61 grandes empresas"). El botón **"¿Cómo se calcula la nota?"** enseña la cuenta del dominio analizado, los puntos de cada regla y por qué, los topes, qué significa cada letra y lo que se informa sin puntuar, en los tres idiomas. No mide la eficacia real del filtrado ni el factor humano, y así lo dice.
* **Inicio de sesión y proveedor de identidad (v5.4):** si el inicio de sesión de Microsoft 365 del dominio lo **gestiona** Microsoft Entra ID o está **federado** con otro proveedor de identidad, y con cuál (Okta, Duo, AD FS, PingFederate, OneLogin…), con lo que Microsoft responde a cualquier navegador. El DNS del propio dominio añade lo que publica (`DirectFedAuthUrl`, `zoomadn`, `duo_sso_verification`). Dice también lo que no puede concluir: «gestionado» no excluye otro proveedor para otras aplicaciones.
* **Posibles ataques a los que está expuesto (v5.4):** reglas fijas convierten lo que se sabe del dominio en los ataques que encajan con él —suplantación del propio dominio o de sus subdominios, fraude desde dominios parecidos, página falsa de inicio de sesión del proveedor que usan de verdad y señuelos de los servicios que verifican el dominio (firma electrónica, archivos compartidos, Jira, reuniones…)—, cada uno con su nivel y la prueba en la que se apoya. No puntúa. Encima del panel DMARC, una tarjeta en lenguaje llano dice si **cualquiera puede enviar correo como @dominio**, con un ejemplo práctico, hasta dónde llega y cómo se cierra.
* **Dominios parecidos (typosquatting):** en segundo plano se generan hasta 80 variantes del dominio (otro TLD, país en el nombre, homoglifos, letras omitidas, cambiadas o repetidas, guion) y se comprueba cuáles están registradas y cuáles **reciben correo**, el vector habitual del fraude de pago. Las que comparten MX o NS con el auditado, o le delegan el SPF o los informes DMARC, se marcan como probablemente propias. Las 3 primeras que reciben correo se buscan en los logs de certificados, y de las que reciben correo se pide la fecha de alta por RDAP. No puntúa.
  * **Veredicto de riesgo por parecido**, con reglas fijas y sus motivos a la vista (`assessLookalikeRisk`):
    * **Alto:** puede enviar correo autenticado y se registró hace menos de 90 días, o es un homoglifo que puede enviarlo.
    * **Medio:** puede enviar correo autenticado, porque tiene buzones en un proveedor (Google, Microsoft, Zoho…) o un SPF que autoriza servidores o servicios de envío. También es medio sin fecha de registro si su primer certificado tiene menos de 30 días, o si está aparcado y es nuevo.
    * **Bajo:** no recibe correo, o solo lo reenvía (Namecheap, Porkbun, Cloudflare Email Routing, ImprovMX, Forward Email) o lo aparca.
    * **Propio:** vinculado al auditado.

    El panel y el informe ordenan por riesgo, y la insignia cuenta los de riesgo alto o, si no hay, los de medio. Un parecido con más de 5 años de registro baja un nivel, y uno nuevo que no puede enviar queda en medio. Se puede marcar un parecido como propio; la marca se queda en el navegador. Si hay alguno de riesgo alto, un aviso encima de la tabla (y en el informe) sugiere revisarlo, sin acusar a nadie. Ninguna señal prueba intención: un parecido puede ser de una empresa legítima con un nombre cercano.
* **Subdominios con correo:** de los nombres vistos en certificados públicos se consultan los que parecen enviar correo (news., marketing., mail.…): su SPF, sus MX y la política DMARC que les aplica, la suya o la heredada con `sp`. Un `p=reject` con `sp=none` deja suplantable justo el subdominio de los boletines. No puntúa.
* **Superficie de envío:** cuántos servicios autorizados en el SPF pueden enviar como el dominio. Se informa, no puntúa.
* **Visor de informes agregados DMARC (RUA):** arrastra un `.xml`, `.xml.gz` o `.zip` y obtén quién envía en nombre del dominio, con qué volumen y qué porcentaje autentica. Descompresión y parseo **en el navegador**, sin subir el fichero a ningún sitio.
* **Ajustes de privacidad:** resolver DoH elegible (Google / Cloudflare / Quad9 / propio), proxy CORS público **opt-in**, consulta del tenant de Microsoft (activada, con interruptor) y botón de refresco forzado que salta la caché de 5 minutos.
* **Instalable (PWA), ligera y sin terceros para renderizar:** se publica empaquetada y minificada (89 KB comprimidos al abrirse; idiomas, informe y detector de awareness se descargan solo si se usan), con un service worker que sirve de caché lo que lleva hash, tipografías autoalojadas y CSP declarada.

## 🏗️ Arquitectura del Sistema

Este proyecto está construido bajo una arquitectura **Pure Frontend (Serverless)**:

* **Proceso en el navegador:** los registros se consultan y se interpretan en el cliente. La única pieza de servidor es un Cloudflare Worker opcional, para consultas que un navegador no puede hacer o que necesitan caché.
* **DNS-over-HTTPS (DoH):** Utiliza las APIs públicas de Google DNS y Cloudflare DNS con fallback automático.
* **Certificate Transparency (crt.sh, Certspotter):** los nombres de los certificados públicos del dominio alimentan el detector de awareness, el hospedaje del correo, los subdominios con correo y los certificados de los dominios parecidos.
* **RDAP (registros de cada TLD):** la fecha de alta de los dominios parecidos que reciben correo dice si un certificado reciente es una campaña en preparación (dominio nuevo) o una renovación (dominio antiguo).
* **Módulos ES6:** Separación estricta de responsabilidades en `/js/`. Se desarrolla y se prueba sin construir; lo publicado sale de `scripts/build.mjs` (esbuild).

```
js/
├── bootstrap.js         # Punto de entrada: cablea el DOM (formulario, idioma, modales, PWA)
├── app.js               # runAnalysis(): lanza el análisis y pinta el resultado
├── analysis.js          # performAnalysis(): el análisis completo, sin interfaz (también en Node)
├── lookalike.js         # Dominios parecidos: variantes, clasificación y veredicto de riesgo (puro)
├── state.js             # Estado global compartido (rompe el ciclo app ↔ export)
├── settings.js          # Preferencias: resolver DoH, proxy CORS opt-in, tenant, firmas externas
├── api.js               # Motor DoH (getMX, getSPF, getDMARC, getDKIM…): caché, dedup y cola por zona
├── dnsWire.js           # Formato binario de DNS (RFC 8484), para Quad9 (puro)
├── ct.js                # Certificate Transparency (crt.sh + Certspotter), compartido
├── rdap.js              # RDAP del dominio auditado y fecha de registro de los parecidos (IANA)
├── mailSubdomains.js    # Subdominios con correo vistos en CT: selección y clasificación (puro)
├── remediation.js       # Registros de corrección opcionales (desactivado por defecto en Ajustes)
├── techStack.js         # Mapa consolidado de pila tecnológica por áreas de negocio (puro)
├── analyzer.js          # Identificación de proveedores/SEGs + scoring por categorías
├── viewmodel.js         # Derivaciones de presentación compartidas por ui.js y export.js
├── ui.js                # Fachada de presentación: tooltips, i18n del DOM y orquestación
├── ui/                  # Un módulo por panel
│   ├── scorePanel.js        # Nota, hallazgos y desglose por categoría
│   ├── summaryPanel.js      # Cabecera y tarjetas resumen
│   ├── mxPanel.js           # MX, proveedor y capas de seguridad (SEG/ICES)
│   ├── spfPanel.js          # Registro, tabla de mecanismos y árbol de lookups
│   ├── dmarcPanel.js        # Política y destinos de informe
│   ├── dkimBimiPanel.js     # DKIM y BIMI (incluido el VMC)
│   ├── reputationPanel.js   # Reputación RBL
│   ├── advancedDnsPanel.js  # MTA-STS, TLS-RPT, DNSSEC, DANE, SRV, NS
│   ├── awarenessPanel.js    # Detector de awareness + analizador de cabeceras
│   ├── attacksPanel.js      # Posibles ataques a los que está expuesto (reglas de attacks.js)
│   ├── lookalikePanel.js    # Dominios parecidos (typosquatting) y sus certificados
│   ├── mailSubdomainsPanel.js # Subdominios con correo
│   ├── techStackPanel.js    # Pila tecnológica consolidada por áreas de negocio
│   ├── remediationPanel.js  # Plan de remediación en vivo (opt-in en Ajustes)
│   ├── scoreMethod.js       # "¿Cómo se calcula la nota?", generado de las constantes del motor
│   └── dmarcReportPanel.js  # Visor de informes agregados (RUA)
├── dmarc.js             # Semántica RFC 9989: Tree Walk, t/pct, enforcement (módulo puro)
├── identity.js          # Inicio de sesión: gestionado/federado y proveedor de identidad (módulo puro)
├── attacks.js           # Suplantación y posibles ataques, con reglas fijas (módulo puro)
├── dmarcReport.js       # Descompresión (.gz/.zip) y agregación de informes RUA — 100% local
├── awarenessDetector.js # Detector de plataformas de Awareness/PhishSim (DNS + CT logs)
├── headerAnalyzer.js    # Detección por cabeceras de correo (cubre el punto ciego DNS)
├── knowledge.js         # Base de conocimiento de vendors (KB 3.7.1, versionada)
├── i18n.js              # Carga de idiomas (el español va con la app; inglés y alemán, bajo demanda)
├── i18n/                # Un diccionario por idioma: es.js, en.js, de.js (paridad verificada por tests)
├── lang.js              # Idioma activo, idiomas soportados y locale de fechas
├── export.js            # Motor de exportación (Word / PDF / Google Docs), cargado bajo demanda
├── docsExport.js        # Portapapeles de Google Docs (dentro del clic, como exige Safari)
├── parsers.js           # Parsers y validadores de registros DNS
└── utils.js             # Helpers, incluido el tagged template html`` (XSS-safe)

scripts/build.mjs        # Versión publicable en dist/: empaquetada, minificada y con hash (esbuild)
scripts/calibrate.mjs    # Calibración de las letras contra una lista de dominios (Node 22)
sw.js                    # Service worker: cachea la app (lo que lleva hash, de caché), nunca el tráfico externo
worker/realm.js          # Cloudflare Worker: puente CORS hacia el servicio de Microsoft que dice cómo inicia sesión un dominio
manifest.webmanifest     # PWA instalable
css/fonts/               # Tipografías autoalojadas (sin Google Fonts)
```

## 🛠️ Tecnologías utilizadas

* HTML5 / CSS3 (Vanilla — sin frameworks)
* JavaScript Vanilla (ES6+ Modules)
* API de DNS-over-HTTPS (Google / Cloudflare / Quad9 o un resolver propio, configurable)
* Certificate Transparency API (crt.sh + Certspotter)
* RDAP (RFC 9083), con el bootstrap de IANA (RFC 9224)
* Vitest + jsdom (tests), ESLint + Prettier (calidad), GitHub Actions (CI/CD)
* PWA (service worker + manifest) y tipografías autoalojadas: cero dependencias de terceros para renderizar

---

## 🔐 Privacidad y servicios de terceros

El análisis se hace en el navegador, con un pequeño servicio propio (un Cloudflare Worker).
Estos son los servicios que reciben datos; el pie de la app lleva la misma información como
nota de privacidad. Las consultas a Microsoft, el Worker, el logotipo BIMI, la descarga de
MTA-STS y el proxy CORS se encienden o apagan en Ajustes; las de certificados y RDAP, no.

* **DNS-over-HTTPS:** todas las consultas DNS. Por defecto Google (`dns.google`) con
  Cloudflare y Quad9 como respaldo. En **Ajustes** puedes elegir el resolver o poner el
  tuyo; con un resolver propio **no se usa ningún resolver público de respaldo**, aunque el
  dominio sigue llegando a los demás servicios de esta lista. A Quad9 se le pregunta en
  formato binario (RFC 8484). A Google se le pide
  `edns_client_subnet=0.0.0.0/0`: sin eso reenviaría una aproximación de tu red a los DNS
  autoritativos del dominio auditado.
* **Servidores del dominio auditado.** La descarga directa de la política MTA-STS es una
  petición CORS: dejaría en los registros del dominio auditado tu IP y el `Origin` de la app. Viene
  **apagada** (ajuste *Descargar la política MTA-STS*): MTA-STS se comprueba solo por DNS y
  se acredita como "publicada, sin verificar". El **logotipo BIMI sí se carga por defecto**
  (ajuste *Cargar logotipos BIMI*): una imagen no lleva `Origin` y la página va sin
  `Referer`, así que el servidor del logo —casi siempre una CDN— solo ve tu IP. Apagado, se
  carga con un clic. Ninguna petición lleva `Referer`.
* **Proxy CORS `api.allorigins.win`** (descarga de la política MTA-STS cuando el navegador
  la bloquea por CORS): **desactivado por defecto**. Sin él, una política que no se pueda
  descargar cuenta como *publicada, sin verificar*. Se activa en Ajustes.
* **Certificate Transparency (`crt.sh` y `api.certspotter.com`):** el dominio auditado y,
  como mucho, los 3 dominios parecidos que reciben correo viajan como parámetro de
  búsqueda. Primero se pregunta al servicio propio de la app; el navegador va directo si
  falla o está apagado. Alimentan awareness, hospedaje, subdominios con correo y los certificados de
  los parecidos. Nunca se contacta con el dominio auditado.
* **RDAP (`data.iana.org` y el registro de cada TLD):** la lista de IANA dice qué registro
  atiende cada TLD, y a ese registro (Verisign para `.com`, Google para `.app`…) se le pide
  el registrador, la fecha de alta y la caducidad del **dominio auditado** y la fecha de alta
  de, como mucho, 10 dominios parecidos que reciben correo. La consulta va solo al registro
  del TLD; los servidores del dominio auditado nunca reciben nada. Muchos ccTLD (`.es`, `.de`,
  `.io`, `.eu`…) no publican RDAP: ahí los metadatos quedan sin saber, y para los parecidos
  que se miran en CT el historial de certificados de crt.sh hace de respaldo.
* **Microsoft (`login.microsoftonline.com`):** el documento OIDC público dice si el dominio
  está en un tenant de Microsoft Entra. Recibe el dominio auditado; **activado por
  defecto** porque va a Microsoft y no a los servidores del dominio auditado, y se apaga en
  Ajustes (*Consultar el tenant de Microsoft*). Sin credenciales ni `Referer`.
* **Servicio propio de la app (`esc-realm.daniel-sanmartin.workers.dev`, Cloudflare Worker propio de la app, `worker/realm.js`):** el servicio de Microsoft que dice cómo inicia sesión un dominio no envía CORS, así que el Worker hace de puente, y también busca certificados en crt.sh y, con una clave, en Certspotter. Recibe el dominio auditado y hasta 3 parecidos, quita la query de la URL del proveedor, solo contesta a esta app, limita las peticiones por IP y guarda las respuestas de certificados hasta 24 horas, sin asociarlas al visitante. **Activado por defecto** porque nunca toca los servidores del dominio auditado; se apaga en Ajustes (*Usar el servicio propio de la app*).
* **Tipografías:** autoalojadas en `css/fonts/`. La app **no hace ninguna petición a
  Google Fonts**.
* **Content-Security-Policy** declarada en `index.html`: `default-src 'self'`,
  `script-src 'self'`, `base-uri 'none'` y `form-action 'none'`. `connect-src` enumera
  los servicios de arriba y además admite `https:` en general, porque la comprobación
  de MTA-STS pide la política a `mta-sts.<dominio-auditado>`, un host que solo se
  conoce en tiempo de ejecución y para el que CSP no tiene comodín.

Son 100% locales, sin ninguna petición de red: el **análisis por cabeceras de correo** y el
**visor de informes agregados DMARC** (el fichero RUA no se sube a ningún sitio; ni siquiera
se resuelven PTR de las IPs, porque un informe DMARC es el mapa de remitentes de una
organización).

---

## 💻 Instalación y Uso Local

Si prefieres ejecutar este proyecto de forma local en tu máquina:

1. Clona este repositorio:
   ```bash
   git clone https://github.com/danielsanmartin-lang/Email-Security-Checker.git
   ```
2. Accede al directorio:
   ```bash
   cd Email-Security-Checker
   ```
3. Dado que la aplicación utiliza **Módulos ES6**, el navegador bloqueará la carga de archivos locales por políticas de seguridad (CORS). Es necesario servir el proyecto mediante un servidor HTTP local. Puedes levantarlo fácilmente:
   * **Con Python (Recomendado):**
     ```bash
     python3 -m http.server 8080
     ```
   * **Con Node/NPM:**
     ```bash
     npx http-server -p 8080
     ```
4. Abre tu navegador y accede a **`http://localhost:8080`**.

### Desarrollo: Tests, Lint y Formato

El proyecto incluye `package.json` con scripts y dependencias de desarrollo (Vitest, ESLint, Prettier):

```bash
npm ci             # instala devDependencies desde package-lock (reproducible)

npm test           # ejecuta toda la suite de tests (Vitest)
npm run test:watch # modo watch
npm run coverage   # tests + informe de cobertura (v8) con umbrales bloqueantes
npm run lint       # ESLint sobre js/, sw.js y scripts/ (recommended, --max-warnings=0)
npm run build      # versión publicable en dist/ (esbuild: empaquetada, minificada, con hash)
npm run format     # Prettier (formatea js/)
```

La app funciona sin construir (así se desarrolla y así corren los tests). Para probar lo
que se publica: `npm run build` y servir `dist/` (por ejemplo, `npx http-server dist -p 8100`).

La suite (**901 tests**, cobertura ~95 %) cubre el módulo de Awareness (fixtures DNS
mockeados), el análisis por cabeceras (`headerAnalyzer`), los parsers y validadores
(`parseSPF` con índices, `parseDMARC`, `parseMTASTSPolicy`, `validateMTASTSPolicy`,
`analyzeDKIMRecord` con RSA y Ed25519, `validateTlsRptRua`, `checkMtaStsMxCoverage`),
el analizador (`extractRootDomain`, `collectSpfTreeIssues`, `calculateScoreAndFindings`,
el modelo de **categorías ponderadas** y todos los findings), la **capa DNS** (`queryDNS`
con resolver configurable y validación de `Status`, caché TTL, dedup en vuelo,
**cola con tope por zona, prioridad y cancelación** —con tests de regresión de *deadlock*— y
**reintento ante SERVFAIL**, `getSPFLookupTree` con CIDR, bucles, PermError y void lookups, `fetchMTASTSPolicyFile`,
`checkRBL`, `getDNSSEC`, `checkDMARCExternalAuth`), el **visor de informes RUA**
(parseo, agregación, `.gz`, `.zip` y ficheros corruptos), el **esquema de la base de
conocimiento** (patrones válidos, sin duplicados) y las utilidades (`normalizeDomain`
IDN/FQDN, `isValidDomain`, `parseDkimSelectors`, helper `html``) y la **paridad del
diccionario i18n** (mismas claves, sin cadenas vacías y con los mismos marcadores de
posición en los tres idiomas), los **logs CT** (`ct.js`: carrera entre fuentes, caché,
caída de crt.sh), el **anexo de corrección** (`remediation.js`) y la **construcción**
(`scripts/build.test.js`: todo lo que referencia el sitio existe, y el motor de análisis
minificado da la misma nota que sin construir).

Además hay dos niveles de pruebas con **jsdom**:
* `render.dom.test.js` — `renderResults`/`generateReportHTML`, escapado anti-XSS y
  completitud del informe.
* `integration.dom.test.js` — monta `index.html` de verdad con la capa DoH simulada y
  recorre el flujo completo (submit → análisis → render), el cambio de idioma, NXDOMAIN,
  la validación de entrada y el descarte de análisis obsoletos. Cada caso cablea la página
  con `init()` de `bootstrap.js` y la desmonta con el `dispose()` que devuelve, en vez de
  despachar `DOMContentLoaded`: así no hereda listeners ni URL de los casos anteriores.

Cada push/PR ejecuta en CI mediante GitHub Actions:
* **`ci.yml`** — lint (**bloqueante**) + tests con cobertura (**umbrales bloqueantes**) +
  construcción + `npm audit` (informativo), en Node 22 y 24. El informe de cobertura se publica como artefacto.
* **`pages.yml`** — despliegue a GitHub Pages **solo si pasan lint y tests**, publicando
  únicamente `dist/` (`npm run build`): ni tests ni código sin construir. Requiere configurar
  Settings → Pages → Source como "GitHub Actions".
* **`codeql.yml`** — análisis estático de seguridad (CodeQL, `security-extended`) en cada
  push/PR y de forma programada semanalmente.

