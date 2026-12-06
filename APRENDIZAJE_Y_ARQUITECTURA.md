# PhishLens — Aprendizaje y Arquitectura

Esta guía explica en español cómo funciona **PhishLens** por dentro, qué conceptos de Blue Team / SOC aplica y cómo se conecta con el resto del portfolio (`SentinelLog` y `ThreatPulse-IOC`).

---

## 1. ¿Por qué analizar correos `.eml` de forma 100% offline?

En un SOC (Security Operations Center), cuando un usuario reporta un correo sospechoso, **nunca** hacés clic en los links ni abrís los adjuntos en tu equipo. Tampoco conviene subir correos internos con datos confidenciales a servicios públicos de terceros sin permiso.

El primer paso de triage (SOC L1/L2) es **análisis estático y offline** del archivo crudo `.eml` (formato RFC 5322 / MIME):
- No genera tráfico de red (el atacante no se entera de que estás analizando su campaña mediante píxeles de tracking o tokens únicos en la URL).
- No ejecuta macros, scripts ni HTML embebido.
- Permite calcular el hash **SHA-256** de los adjuntos y extraer **IOCs** (IPs, dominios, URLs, correos) de forma segura y **defangueada** (`hxxps://`, `[.]`) para documentar el incidente sin riesgo de clics accidentales.

---

## 2. Qué revisa PhishLens (y por qué importa en un SOC)

### A. Autenticación de correo (SPF, DKIM y DMARC)
Cuando un servidor de correo recibe un mensaje, agrega el header `Authentication-Results` (y/o `Received-SPF`). PhishLens lee esos headers sin consultar DNS:
- **SPF (Sender Policy Framework)**: verifica si la IP que envió el correo estaba autorizada en el DNS del dominio remitente. Un `spf=fail` indica que el servidor emisor no tiene permiso para mandar correos en nombre de ese dominio.
- **DKIM (DomainKeys Identified Mail)**: verifica una firma criptográfica en los headers y el cuerpo. Si falla (`dkim=fail`), el mensaje fue alterado o falsificado. Además, PhishLens revisa si el dominio firmante (`d=`) coincide con el dominio visible en `From`.
- **DMARC**: une SPF y DKIM exigiendo **alineación** con el dominio visible en `From`. Si falla (`dmarc=fail`), hay alta probabilidad de suplantación (*spoofing*).

### B. Spoofing de headers (`From` vs `Reply-To` y `Return-Path`)
- **`From` vs `Reply-To`**: en ataques de *Business Email Compromise* (BEC), el atacante falsifica el `From` para parecer un ejecutivo o proveedor, pero configura un `Reply-To` bajo su control para recibir las respuestas.
- **`From` vs `Return-Path`**: `Return-Path` refleja el remitente real del sobre SMTP (a dónde vuelven los rebotes). Si difiere del `From` junto con fallos de autenticación, refuerza la sospecha.
- **Display Name Spoofing**: poner `"Microsoft Account Team"` o `"ceo@empresa.com"` en el nombre visible cuando la dirección real es `attacker@dominio-raro.xyz`.

### C. Análisis de enlaces (Links) — `MITRE ATT&CK T1566.002`
PhishLens parsea el HTML con `html.parser` (de la librería estándar de Python) y busca:
- **Texto visible distinto del destino (`URL-001`)**: el enlace muestra `https://account.microsoft.com/security/review`, pero el atributo `href` lleva a `https://rnicrosoft-alerts.xyz/oauth2/verify`.
- **IP literal (`URL-002`)**: enlaces directos a una IP (`http://198.51.100.42/...`) en lugar de un dominio legítimo.
- **Ofuscación (`URL-003`)**: uso de `@` en la URL (`https://confiable.com@atacante.xyz`), URIs `javascript:`/`data:`, o dominios internacionales en **Punycode** (`xn--...`).
- **Acortadores y TLDs abusados (`URL-004`)**: acortadores (`bit.ly`, `tinyurl.com`) que ocultan el destino real, y TLDs con alta tasa de abuso (`.xyz`, `.click`, `.top`, `.zip`, etc.).
- **Formularios embebidos (`URL-005`)**: etiquetas `<form action="...">` dentro del correo para robar credenciales directamente.

### D. Dominios lookalike, homógrafos y typosquatting — `MITRE ATT&CK T1583.001`
En `src/phishlens/brands.py` se mantiene un catálogo offline de marcas muy suplantadas (tanto globales como LATAM: Microsoft, Google, PayPal, Mercado Libre, Mercado Pago, Banco Galicia, Santander, BBVA, GitHub, etc.). Para cada dominio encontrado en headers o links:
1. **Descarta dominios oficiales y sus subdominios** (evita falsos positivos con `notifications@github.com` o `login.microsoftonline.com`).
2. **Decodifica Punycode (`idna`)** y detecta **ataques homógrafos** con letras cirílicas o griegas idénticas a la vista (por ejemplo, `xn--mercadopag-nvi.click`, que decodifica a `mercadopagо.click` usando una `о` cirílica).
3. **Normaliza trucos visuales y leetspeak**: convierte `rn` → `m` (`rnicrosoft`), `vv` → `w`, `1` → `l` (`paypa1`), `0` → `o`.
4. **Combo-squatting**: detecta marcas metidas dentro de dominios ajenos (`mercadopago-alerta.click`).
5. **Distancia de edición (Damerau-Levenshtein)**: detecta errores de tipeo cercanos (`microsft.com`, `payapl.com`).

### E. Adjuntos riesgosos y SHA-256 — `MITRE ATT&CK T1566.001` y `T1036.007`
PhishLens extrae cada adjunto en memoria, calcula su **SHA-256** sin tocar el disco y clasifica riesgos:
- **Doble extensión (`ATT-001`, `T1036.007`)**: archivos como `Factura_AFIP_2026.pdf.xlsm` o `Comprobante.pdf.exe` que aprovechan que Windows oculta la última extensión por defecto.
- **Ejecutables y scripts (`ATT-002`)**: `.exe`, `.ps1`, `.vbs`, `.js`, `.hta`, `.lnk`, `.iso`, etc.
- **Office con macros (`ATT-003`)**: `.docm`, `.xlsm`, `.pptm`, `.xlsb`.
- **HTML/SVG smuggling (`ATT-004`, `T1027.006`)**: adjuntos `.html`/`.svg` usados para mostrar formularios falsos offline o reconstruir payloads en el navegador.
- **Desajuste de tipo MIME (`ATT-006`)**: archivo que dice ser `.pdf` pero declara `Content-Type: application/x-msdownload`.

---

## 3. Arquitectura del código

El proyecto sigue un diseño modular y fácil de testear bajo `src/phishlens/`:

```text
src/phishlens/
├── models.py     # Dataclasses inmutables y enums (ParsedEmail, Finding, IOC, AnalysisReport)
├── parser.py     # Parser offline de .eml con stdlib (email, html.parser, hashlib, ipaddress)
├── brands.py     # Detector offline de homógrafos IDN, leetspeak, combo-squatting y typosquatting
├── detector.py   # Motor de reglas, puntaje 0-100, veredicto, mapeo MITRE ATT&CK y defanging
├── stix.py       # Exportador STIX 2.1 (bundle de indicators) compatible con ThreatPulse-IOC
├── report.py     # Generador de reportes HTML autocontenidos (Jinja2) y sitio demo estático
├── cli.py        # Interfaz CLI con Typer + tablas/paneles Rich
└── templates/
    ├── report.html  # Reporte individual autocontenido (CSS inline, sin CDN)
    └── index.html   # Dashboard demo para GitHub Pages
```

### Flujo de datos
```text
archivo.eml
   │
   ▼  parser.py (stdlib only, 0 red)
ParsedEmail (headers, SPF/DKIM/DMARC, links, adjuntos + SHA-256, IPs)
   │
   ▼  detector.py + brands.py
AnalysisReport (risk_score 0-100, verdict, findings + MITRE ATT&CK, IOCs defangueados)
   │
   ├──► cli.py       → Tabla Rich en terminal
   ├──► json         → JSON estructurado para SIEM / scripts
   ├──► report.py    → Reporte HTML estático autocontenido (y sitio GitHub Pages)
   └──► stix.py      → Bundle STIX 2.1 para ThreatPulse-IOC / TIP
```

---

## 4. Cómo se conecta con ThreatPulse-IOC y el resto del portfolio

- **PhishLens** cubre el triage inicial de correo sospechoso (Initial Access — `T1566`) y exporta los IOCs en **STIX 2.1** usando exactamente las mismas convenciones de patrones (`ipv4-addr:value`, `domain-name:value`, `url:value`, `email-addr:value`, `file:hashes.'SHA-256'`) que **ThreatPulse-IOC**.
- En un flujo real de analista SOC:
  1. Recibís un `.eml` reportado por un usuario.
  2. Corrés `phishlens analyze correo.eml --html-out reporte.html --stix-out iocs.stix.json`.
  3. Adjuntás `reporte.html` al ticket del incidente y usás los IOCs del bundle STIX 2.1 para bloquear en firewall/EDR o consultar reputación en **ThreatPulse-IOC**.

---

## 5. Cómo probarlo y extenderlo

- **Ejecutar tests y linter**:
  ```bash
  ruff check .
  pytest --cov=phishlens --cov-report=term-missing
  ```
- **Regenerar el sitio demo estático**:
  ```bash
  sh samples/build_demo.sh
  ```
- **Ideas para próximas iteraciones**:
  - Reglas adicionales para QR phishing (extracción de imágenes embebidas) o encabezados `X-Originating-IP` / `X-Mailer`.
  - Soporte para parsear `.msg` (Outlook) además de `.eml`.
  - Reglas YAML personalizables por organización (lista de dominios internos y VIPs para detectar BEC dirigido).
