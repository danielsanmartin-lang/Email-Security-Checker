# 🛡️ Email-Security-Checker

**English** · [Español](README.es.md)

**Find out how well a domain's email is protected, using only what it publishes to the world.**

Type a domain and get a graded report in seconds: who runs its email, what filters it, whether anyone could send mail in its name, and which lookalike domains could be used against it. It works from public sources (DNS, certificate logs, domain registries), needs no sign-up and, by default, sends no analysis requests to the audited domain's own servers; the one exception is its BIMI logo, which you can turn off in Settings.

### 🚀 [Try the app](https://danielsanmartin-lang.github.io/Email-Security-Checker/)

![Start screen: a single search box for the domain to analyse](docs/screenshots/home.webp)

> The screenshots show a fictional company, `acme.example`, with simulated data. No real organisation appears in them.

---

## 💡 What you get

### A grade you can explain

One score from 0 to 100 (A+ to F) built on three axes: **spoofing** (60%), **inbound filtering** (25%) and **transport** (15%). Every point is accounted for in the breakdown, and **How is the grade calculated?** shows the working for the domain on screen. The grades are calibrated against 61 large-company domains, so you can also see how the domain compares.

![Overall grade with its findings, the breakdown by axis and the summary cards](docs/screenshots/overview.webp)

### Who runs the email, and what protects it

The MX record says who *filters* the mail, not where the mailboxes *live*. The app answers both questions separately, adds how people sign in to Microsoft 365, and looks for security awareness and phishing simulation platforms. Each verdict comes with its evidence, and when public data is not enough, it says so instead of guessing.

<table>
  <tr>
    <td width="50%" valign="top"><img src="docs/screenshots/provider.webp" alt="Email provider panel: inbound filter, mailbox platform, hosting and sign-in"></td>
    <td width="50%" valign="top"><img src="docs/screenshots/awareness.webp" alt="Security awareness detector with its confidence level, evidence and blind spots"></td>
  </tr>
</table>

### The attacks that fit this organisation

Fixed rules turn the findings into the attacks the domain is most exposed to: spoofing of its own name, fraud from a lookalike, a fake sign-in page for the provider it really uses, or lures based on the services it has verified. These are possibilities backed by evidence, not observed attacks.

![Possible attacks, sorted by priority, each with its evidence](docs/screenshots/attacks.webp)

### Lookalike domains, ranked by risk

Up to 100 variants of the name are checked (other TLDs, homoglyphs, missing or swapped letters, typical fraud affixes). For those that can receive email, the app looks up when they were registered and, for the first three, their certificates. Each one gets a risk level with the reasons in plain sight, and you can mark the ones that are yours.

![Lookalike domains with technique, risk level, registration date and certificate](docs/screenshots/lookalikes.webp)

### Can anyone send email as this domain?

A plain-language answer above the DMARC details, with what to change to close the gap. Subdomains get the same check, because a strict policy on the main domain can still leave the newsletter subdomain open.

<p align="center"><img src="docs/screenshots/dmarc.webp" width="60%" alt="DMARC panel explaining whether the domain can be spoofed and how to fix it"></p>

![Subdomains that send or receive mail and the DMARC policy that applies to each](docs/screenshots/subdomains.webp)

### Every record, decoded

SPF is broken down mechanism by mechanism, with the service behind each one and the full lookup tree against the limit of 10. MTA-STS, TLS-RPT, DANE, DNSSEC, SRV and the TXT verifications have their own panel.

![SPF record with its identified services and lookup tree](docs/screenshots/spf.webp)

<details>
<summary><b>See the advanced DNS panel</b></summary>

![Advanced DNS: MTA-STS, TLS-RPT, name servers, SRV, DANE, DNSSEC and TXT verifications](docs/screenshots/transport.webp)

</details>

### A report ready to share

Export to **Google Docs, Word (.doc), PDF, Markdown or JSON**. Optionally enable the **Remediation Plan** in Settings (off by default) to include copy-ready DNS records in the UI and exported reports.

## 🔎 What it checks

| Area | Checks |
| --- | --- |
| **Spoofing** | SPF (lookup limit, broken includes, void lookups), DKIM (key strength, revoked keys, test mode), DMARC (effective policy under RFC 9989, subdomains, alignment, external report destinations, management tools) |
| **Filtering and hosting** | Email provider (incl. Amazon SES Mail Manager with FIPS badge and non-routable verification MXs), secure email gateway (SEG) or Integrated Cloud Email Security (ICES, incl. Cloudflare Email Security), cloud, hybrid or on-premises mailboxes, Microsoft 365 sign-in |
| **Transport** | MTA-STS, TLS-RPT, DANE, DNSSEC |
| **Exposure** | Consolidated Tech Stack (6 business areas), audited-domain RDAP context (registrar, brand protection, age, expiry), lookalike domains, subdomains with mail, services allowed to send as the domain, possible attacks |
| **Informational, not scored** | BIMI, blocklists (best effort: many reject queries from public resolvers), security awareness platforms, opt-in Remediation Plan |

**Advanced tools**, off by default because they need data only the domain's administrator usually has: a **DMARC aggregate report (RUA) viewer**, an **email header analyser** and manual **DKIM selectors**. The viewer and the analyser work entirely in your browser: nothing is uploaded.

The interface is available in **English, Spanish and German**, can be installed as an app (PWA), and lets you choose the DNS resolver.

> **What it cannot tell you:** public data shows how email is set up, not how well the filtering works or how people react to a phishing email. Treat the result as a well-founded starting point, not as a penetration test.

---

## 🏗️ System architecture

This project is built on a **Pure Frontend (Serverless)** architecture:

* **Processing in the browser:** records are queried and parsed on the client. The only server piece is an optional Cloudflare Worker for lookups that browsers cannot make or that need a cache.
* **DNS-over-HTTPS (DoH):** Uses the public Google DNS and Cloudflare DNS APIs with automatic fallback.
* **Certificate Transparency (crt.sh, Certspotter):** the names on the domain's public certificates feed the awareness detector, mail hosting, subdomains with mail and the lookalike domains' certificates.
* **RDAP (each TLD's registry):** the registration date of lookalike domains that receive email shows whether a recent certificate is a campaign being prepared (new domain) or a renewal (old domain).
* **ES6 modules:** Strict separation of concerns in `/js/`. It is developed and tested without a build step; the published version comes out of `scripts/build.mjs` (esbuild).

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

## 🛠️ Technologies used

* HTML5 / CSS3 (vanilla — no frameworks)
* Vanilla JavaScript (ES6+ modules)
* DNS-over-HTTPS API (Google / Cloudflare / Quad9 or your own resolver, configurable)
* Certificate Transparency API (crt.sh + Certspotter)
* RDAP (RFC 9083), with IANA bootstrap (RFC 9224)
* Vitest + jsdom (tests), ESLint + Prettier (quality), GitHub Actions (CI/CD)
* PWA (service worker + manifest) and self-hosted fonts: zero third-party dependencies to render

---

## 🔐 Privacy and third-party services

The analysis runs in the browser, with one small service of its own (a Cloudflare Worker).
These are the services that receive data; the app's footer carries the same information as a
privacy note. The Microsoft lookups, the Worker, the BIMI logo, the MTA-STS download and the
CORS proxy can be switched on or off in Settings; certificate and RDAP lookups cannot.

* **DNS-over-HTTPS:** all DNS queries. Google (`dns.google`) by default, with Cloudflare and
  Quad9 as fallbacks. In **Settings** you can choose the resolver or enter your own; with your
  own resolver **no public fallback resolver is used**, although the domain still reaches the
  other services below. Quad9 is queried in binary format (RFC 8484). Google is sent `edns_client_subnet=0.0.0.0/0`: without it, Google would
  forward an approximation of your network to the audited domain's authoritative DNS servers.
* **The audited domain's servers.** Fetching the MTA-STS policy directly is a CORS request:
  it would leave your IP address and the app's `Origin` in the audited domain's logs. It is **off**
  by default (setting *Download the MTA-STS policy directly from the audited domain*): MTA-STS
  is checked via DNS only and credited as "published, not verified". The **BIMI logo does load
  by default** (setting *Load the BIMI logo automatically*): an image carries no `Origin` and
  the page sends no `Referer`, so the logo's server — almost always a CDN — sees only your IP.
  With the setting off, the logo loads with one click. No request carries a `Referer`.
* **CORS proxy `api.allorigins.win`** (fetches the MTA-STS policy when the browser blocks it
  because of CORS): **off by default**. Without it, a policy that cannot be downloaded counts
  as *published, not verified*. It can be switched on in Settings.
* **Certificate Transparency (`crt.sh` and `api.certspotter.com`):** the audited domain and,
  at most, the 3 lookalike domains that receive email are sent as search parameters. The app's
  own service is asked first; the browser goes direct if it fails or is switched off. They feed
  awareness, hosting, subdomains with mail and the lookalikes' certificates. The audited
  domain is never contacted.
* **RDAP (`data.iana.org` and each TLD's registry):** IANA's list says which registry serves
  each TLD, and that registry (Verisign for `.com`, Google for `.app`…) is asked for the
  registrar, registration date and expiry of the **audited domain** and the registration date
  of, at most, 10 lookalike domains that receive email. Queries go only to the TLD registry;
  the audited domain's servers never receive anything. Many ccTLDs (`.es`, `.de`, `.io`,
  `.eu`…) do not publish RDAP: in those cases the metadata stays unknown, and for lookalikes
  looked up in CT, crt.sh's certificate history acts as a fallback.
* **Microsoft (`login.microsoftonline.com`):** the public OIDC document says whether the
  domain is in a Microsoft Entra tenant. It receives the audited domain; **on by default**
  because it goes to Microsoft rather than to the audited domain's servers, and it can be
  switched off in Settings (*Look up the Microsoft tenant*). No credentials and no `Referer`.
* **The app's own service (`esc-realm.daniel-sanmartin.workers.dev`, this app's own Cloudflare Worker, `worker/realm.js`):** Microsoft's sign-in discovery service has no CORS, so the Worker relays it, and it also looks up certificates in crt.sh and, with a key, Certspotter. It receives the audited domain and up to 3 lookalikes, strips the query from the provider URL, answers only this app, limits requests per IP and caches certificate answers for up to 24 hours without linking them to the visitor. **On by default** because it never touches the audited domain's servers; switch it off in Settings (*Use the app's own service*).
* **Fonts:** self-hosted in `css/fonts/`. The app **makes no requests to Google Fonts**.
* **Content-Security-Policy** declared in `index.html`: `default-src 'self'`,
  `script-src 'self'`, `base-uri 'none'` and `form-action 'none'`. `connect-src` lists the
  services above and also allows `https:` in general, because the MTA-STS check requests the
  policy from `mta-sts.<audited-domain>`, a host that is only known at runtime and for which
  CSP has no wildcard.

These run 100% locally, with no network requests at all: **email header analysis** and the
**DMARC aggregate report viewer** (the RUA file is not uploaded anywhere; not even PTR
lookups are run on the IPs, because a DMARC report is a map of an organisation's senders).

---

## 💻 Installation and local use

If you prefer to run this project locally on your machine:

1. Clone this repository:
   ```bash
   git clone https://github.com/danielsanmartin-lang/Email-Security-Checker.git
   ```
2. Go into the directory:
   ```bash
   cd Email-Security-Checker
   ```
3. Because the app uses **ES6 modules**, the browser will block loading local files for security reasons (CORS). You need to serve the project through a local HTTP server, which is easy to start:
   * **With Python (recommended):**
     ```bash
     python3 -m http.server 8080
     ```
   * **With Node/npm:**
     ```bash
     npx http-server -p 8080
     ```
4. Open your browser and go to **`http://localhost:8080`**.

### Development: tests, lint and formatting

The project includes a `package.json` with scripts and development dependencies (Vitest, ESLint, Prettier):

```bash
npm ci             # instala devDependencies desde package-lock (reproducible)

npm test           # ejecuta toda la suite de tests (Vitest)
npm run test:watch # modo watch
npm run coverage   # tests + informe de cobertura (v8) con umbrales bloqueantes
npm run lint       # ESLint sobre js/, sw.js y scripts/ (recommended, --max-warnings=0)
npm run build      # versión publicable en dist/ (esbuild: empaquetada, minificada, con hash)
npm run format     # Prettier (formatea js/)
```

The app works without a build step (that is how it is developed and how the tests run). To
try what gets published: `npm run build` and serve `dist/` (for example,
`npx http-server dist -p 8100`).

The suite (**901 tests**, ~95% coverage) covers the Awareness module (mocked DNS fixtures),
header analysis (`headerAnalyzer`), the parsers and validators (`parseSPF` with indices,
`parseDMARC`, `parseMTASTSPolicy`, `validateMTASTSPolicy`, `analyzeDKIMRecord` with RSA and
Ed25519, `validateTlsRptRua`, `checkMtaStsMxCoverage`), the analyser (`extractRootDomain`,
`collectSpfTreeIssues`, `calculateScoreAndFindings`, the **weighted categories** model and
all the findings), the **DNS layer** (`queryDNS` with a configurable resolver and `Status`
validation, TTL cache, in-flight deduplication, **queue with a per-zone cap, priority and
cancellation** — with *deadlock* regression tests — and **retry on SERVFAIL**,
`getSPFLookupTree` with CIDR, loops, PermError and void lookups, `fetchMTASTSPolicyFile`,
`checkRBL`, `getDNSSEC`, `checkDMARCExternalAuth`), the **RUA report viewer** (parsing,
aggregation, `.gz`, `.zip` and corrupt files), the **knowledge base schema** (valid patterns,
no duplicates), the utilities (`normalizeDomain` IDN/FQDN, `isValidDomain`,
`parseDkimSelectors`, the `` html`` `` helper), **i18n dictionary parity** (same keys, no
empty strings and the same placeholders in all three languages), the **CT logs** (`ct.js`:
race between sources, cache, crt.sh outage), the **remediation appendix** (`remediation.js`)
and the **build** (`scripts/build.test.js`: everything the site references exists, and the
minified analysis engine gives the same score as the unbuilt one).

There are also two levels of tests with **jsdom**:
* `render.dom.test.js` — `renderResults`/`generateReportHTML`, anti-XSS escaping and report
  completeness.
* `integration.dom.test.js` — mounts the real `index.html` with a simulated DoH layer and
  runs through the complete flow (submit → analysis → render), language switching, NXDOMAIN,
  input validation and discarding stale analyses. Each case wires up the page with `init()`
  from `bootstrap.js` and tears it down with the `dispose()` it returns, rather than
  dispatching `DOMContentLoaded`: that way it inherits no listeners or URL from earlier cases.

Every push/PR runs in CI through GitHub Actions:
* **`ci.yml`** — lint (**blocking**) + tests with coverage (**blocking thresholds**) +
  build + `npm audit` (informational), on Node 22 and 24. The coverage report is published as an artefact.
* **`pages.yml`** — deploys to GitHub Pages **only if lint and tests pass**, publishing
  only `dist/` (`npm run build`): no tests and no unbuilt code. Requires
  Settings → Pages → Source to be set to "GitHub Actions".
* **`codeql.yml`** — static security analysis (CodeQL, `security-extended`) on every
  push/PR and on a weekly schedule.

