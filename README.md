# CyberSec CRM & Autonomous Threat Intelligence Platform

A full-stack cybersecurity web platform, CRM backend, real-time email threat scanner, and AI email productivity suite built with Node.js, Express, EJS, and native SQLite (`node:sqlite`), paired with a Manifest V3 Chrome Extension for Gmail.

---

## Website Preview

### Landing Page & AEGIS-AI Assistant
Enterprise cybersecurity storefront featuring live trust metrics, service navigation, and the floating **AEGIS-AI Cyber Defense** assistant for interactive security Q&A and instant URL/text threat checks.

![CyberSec Landing Page](docs/screenshots/landing-page.jpg)

### Security Consultation & Lead Intake (`/contact`)
Dedicated client intake portal allowing prospective clients to submit security requirements directly into the CRM and opt in to security updates.

![CyberSec Contact Page](docs/screenshots/contact-page.jpg)

### Admin Portal — Email Threat Radar (`/admin/email-scanner`)
SOC command view displaying real-time inbox threat scoring, phishing & data-leak counters, Chrome Extension live stream integration (Zero Credential Mode), `.eml`/text scanning, multi-class AI classification, and one-click forensic inspection reports.

![CyberSec Email Threat Radar](docs/screenshots/email-threat-radar.png)

---

## Key Features

### 1. Threat Scanner & Email Security Radar
- **Inbound Email Ingestion**: Connect mailboxes via **Google Gmail OAuth 2.0** (`googleapis`), **IMAP over TLS** (`imapflow` + `mailparser`), or direct `.eml` / raw text submission.
- **Autonomous Background Daemon**: Periodically scans connected inboxes (`services/backgroundScanner.js`) with admin controls to toggle, configure, or trigger immediate runs.
- **Multi-Vector Threat Heuristics (`services/threatScanner.js`)**:
  - **Sender & Spoofing Checks**: Display-name brand impersonation and `Reply-To` vs `From` domain mismatch detection.
  - **Malicious Link & URL Analysis**: Flags lookalike/typosquatted brand domains, raw IP address hosts, high-risk TLDs (`.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.buzz`, `.club`, `.work`, `.click`, `.loan`, `.stream`, `.gdn`, `.racing`), and URL shorteners (`bit.ly`, `tinyurl.com`, `is.gd`, `cutt.ly`, `t.co`, `ow.ly`, `rb.gy`, `v.gd`).
  - **Urgency & Social Engineering Detection**: Weighted phrase matching for credential harvesting and coercion lures.
  - **Dangerous Attachment Inspection**: Flags risky file extensions (`.exe`, `.scr`, `.vbs`, `.js`, `.bat`, `.cmd`, `.ps1`, `.iso`, `.img`, `.hta`, `.cpl`, `.docm`, `.xlsm`).
  - **Data Leakage & Secret Scanner**: Detects AWS Access Key IDs (`AKIA...`), GitHub PATs (`ghp_...`), private cryptographic key headers, plaintext password patterns, and Luhn-validated credit card numbers.
- **Multi-Class Email Classifier (`services/emailClassifier.js`)**: Categorizes messages across threat/intent classes with confidence scores and behavioral signals.
- **Forensic Dossier Generator (`services/forensicReportGenerator.js`)**: Produces detailed forensic reports (`views/admin/forensic-report.ejs`) with risk breakdowns, link analysis, and recommended containment actions.

### 2. AEGIS-AI Virtual Security Consultant
- Embedded conversational security assistant (`services/aiChatService.js`, `public/js/chatbot.js`) supporting:
  - Cybersecurity Q&A (Zero-Trust Architecture, 24/7 Managed SOC, Penetration Testing, Regulatory Compliance, Phishing Defense, Ransomware Recovery).
  - Live inline URL and text threat scanning directly inside chat.
  - Interactive lead capture routed into the CRM database.

### 3. AI Email Writer Studio
- Web studio (`/admin/email-writer`) and API (`routes/emailWriterApi.js`, `services/emailWriter.js`) supporting **Google Gemini** (`GEMINI_API_KEY`) and **OpenAI** (`OPENAI_API_KEY`), with tone, audience, length, and purpose presets.

### 4. CRM & Admin Command Portal
- **Public Pages**: Security landing page (`/`), contact form (`/contact`), newsletter signup (`/api/newsletter`), authentication (`/login`, `/register`).
- **Admin Dashboard (`/admin`)**: Lead management (`/admin/leads`), newsletter subscribers (`/admin/newsletter`), Email Threat Scanner (`/admin/email-scanner`), Email Classifier (`/admin/email-classifier`), AI Email Writer (`/admin/email-writer`), and site/account settings (`/admin/settings`).

### 5. Manifest V3 Chrome Extension (`extension/`)
- Injects directly into Gmail (`https://mail.google.com/*`) for one-click in-inbox threat scanning, malicious link highlighting, and an AI Email Writer overlay.
- Can be loaded directly from `extension/` or downloaded as a `.zip` package from `/api/extension/download` (see [`extension/README.md`](extension/README.md)).

### 6. Security & Persistence
- **Database**: Node.js native SQLite (`node:sqlite`) in WAL mode with foreign keys enabled (`database/db.js`) and `/tmp` serverless fallback.
- **Auth & Sessions**: `bcryptjs` password hashing, role-based access (`admin` / `viewer`), invite-code admin registration, and a custom SQLite session store (`middleware/sessionStore.js`).
- **Web Hardening**: `helmet` CSP headers, CSRF token protection (`middleware/csrf.js`), tiered `express-rate-limit` rules (`middleware/rateLimiter.js`), and AES-256-GCM encryption (`services/tokenCrypto.js`) for stored OAuth/IMAP tokens.

---

## Tech Stack

- **Runtime**: Node.js `>= 22.5.0` (uses built-in `node:sqlite` and `node --watch`)
- **Backend**: Express 4, EJS
- **Database**: SQLite via `node:sqlite`
- **Security**: `helmet`, `bcryptjs`, `express-session`, `express-rate-limit`, custom CSRF & AES-256-GCM token encryption
- **Email & AI Integrations**: `googleapis` (Gmail API), `imapflow`, `mailparser`, Google Gemini API, OpenAI API
- **Extension**: Chrome Extension Manifest V3

---

## Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/Arpit27-creator-tech/cybersec.git
cd cybersec
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and fill in your values:
```bash
cp .env.example .env
```

| Variable | Required | Description |
| :--- | :---: | :--- |
| `PORT` | No | Server port (defaults to `3000`) |
| `SESSION_SECRET` | Yes (prod) | Secret for signing sessions and deriving AES-256-GCM token encryption keys |
| `ADMIN_INVITE_CODE` | No | Invite code enabling `admin` role during `/register` |
| `ADMIN_PASSWORD` | No | Initial password for seeded `admin` user (random one-time password generated by `npm run seed` if omitted) |
| `GEMINI_API_KEY` | No | Google Gemini API key for AI Email Writer |
| `OPENAI_API_KEY` | No | OpenAI API key for AI Email Writer fallback/provider |
| `GOOGLE_CLIENT_ID` | No | Google OAuth 2.0 Client ID for Gmail inbox scanning |
| `GOOGLE_CLIENT_SECRET` | No | Google OAuth 2.0 Client Secret |
| `GOOGLE_REDIRECT_URI` | No | OAuth callback URL (defaults to `http://localhost:3000/auth/google/callback`) |
| `FRONTEND_URL` | No | Allowed CORS origin for external frontend deployments |

### 3. Seed the Database
```bash
npm run seed
```
This initializes the SQLite database at `data/app.db`, seeds default site statistics, and creates the initial `admin` user (using `ADMIN_PASSWORD` from `.env`, or generating a random one-time password printed to the terminal if unset). Alternatively, when no users exist yet, the first account registered at `/register` is automatically granted `admin` access.

### 4. Run the Application
```bash
# Development (watch mode)
npm run dev

# Production (runs seed + server)
npm start
```
The server will start at `http://localhost:3000`.

---

## Project Structure

```text
cybersec/
├── server.js                  # Express entrypoint, middleware, route mounting & daemon init
├── package.json               # Dependencies and scripts (start, seed, dev)
├── render.yaml                # Render deployment blueprint
├── vercel.json                # Vercel static & API proxy rewrite configuration
├── database/
│   ├── db.js                  # Native SQLite schema, triggers & /tmp fallback
│   └── seed.js                # Initial admin user & site stats seeder
├── middleware/
│   ├── auth.js                # Session user injection & role guards (requireAuth, requireAdmin)
│   ├── csrf.js                # CSRF token generation & validation
│   ├── rateLimiter.js         # Auth, AI, and form submission rate limiters
│   ├── sessionStore.js        # SQLite-backed express-session store
│   └── validate.js            # Input validation middleware
├── routes/
│   ├── pages.js               # Public pages (/, /contact, /login, /register)
│   ├── auth.js                # Login, register, logout
│   ├── contact.js             # Contact lead submission API
│   ├── newsletter.js          # Newsletter subscription API
│   ├── admin.js               # CRM dashboard, leads, newsletter & settings
│   ├── emailScanner.js        # Gmail OAuth, IMAP, .eml upload, scanner & classifier UI/API
│   ├── aiChat.js              # AEGIS-AI chat, inline scan & lead endpoints
│   ├── emailWriterApi.js      # AI Email Writer presets & generation endpoints
│   └── extensionApi.js        # Chrome Extension status, scan, classify & zip download APIs
├── services/
│   ├── threatScanner.js       # Core heuristic & URL/secret/attachment threat scanner
│   ├── emailClassifier.js     # Multi-class email classification engine
│   ├── forensicReportGenerator.js # Forensic dossier & containment recommendations
│   ├── backgroundScanner.js   # Scheduled background mailbox scanning daemon
│   ├── gmailService.js        # Google OAuth2 & Gmail API client
│   ├── imapService.js         # ImapFlow TLS email fetcher
│   ├── tokenCrypto.js         # AES-256-GCM encryption/decryption for stored credentials
│   ├── emailWriter.js         # Gemini / OpenAI email drafting engine
│   └── aiChatService.js       # AEGIS-AI conversational logic & inline threat scanner
├── views/                     # EJS templates (public pages + admin portal)
├── public/                    # Static CSS and client-side chatbot JS
├── docs/screenshots/          # Application screenshots for documentation
└── extension/                 # Manifest V3 Chrome Extension (Threat Radar & AI Writer)
```

---

## Chrome Extension Setup

1. Open `chrome://extensions` in Chrome/Edge/Brave.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` directory (or download the archive from `/api/extension/download` while running the app).
4. Open [Gmail](https://mail.google.com) to use **`Scan with CyberSec`** on incoming emails or **`AI Writer`** in the compose toolbar.

For detailed extension documentation, see [`extension/README.md`](extension/README.md) and [`CHROMEWEBSTORE.md`](CHROMEWEBSTORE.md).

---

## Deployment

- **Backend (Render)**: Configured via [`render.yaml`](render.yaml) (`npm install` / `npm start` on Node 22.14.0).
- **Frontend Proxy (Vercel)**: Configured via [`vercel.json`](vercel.json) to serve static assets and rewrite `/api/*`, `/auth/*`, `/admin/*`, `/contact`, `/login`, and `/register` requests to the backend service.
