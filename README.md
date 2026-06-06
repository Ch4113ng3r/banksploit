# BankSploit

An **intentionally vulnerable** banking web application for hands-on security
training. It implements a realistic Indian retail-banking app (accounts,
transfers, beneficiaries, cards, loans, bill payments, admin) on **PHP 8.3 /
MySQL 8 / Apache**, where every vulnerability has a configurable difficulty
level (0 = fully vulnerable → 3 = secure) so the same feature can be exploited,
then patched, then re-tested.

> ⚠️ **For local training only.** This app is deliberately insecure. Never
> deploy it on a public network, expose it to the internet, or load it with
> real data.

---

## Setup from scratch

### 1. Prerequisites

- **Docker Desktop** (Windows / macOS / Linux) — includes `docker compose`.
  Make sure it is running before you start.
- **Git** (to clone) — or just download the project ZIP and unzip it.
- Free local ports **443**, **80**, **8081**, **3307**. If something already
  uses them (e.g. IIS or Skype on 80/443), change the ports in `.env` — see
  step 5.

### 2. Get the code

```bash
git clone <your-repo-url> BankSploit
cd BankSploit
```

### 3. Create your config file

Configuration lives in a `.env` file, which is **not** committed. Copy the
template — the defaults work as-is:

```bash
cp .env.example .env        # macOS / Linux
copy .env.example .env      # Windows (cmd)
```

### 4. Build and start

```bash
docker compose up --build
```

The first run downloads images, builds the PHP/Apache container, and
auto-imports the database schema and seed data. When you see the containers
become healthy, open:

| URL | What |
|-----|------|
| **https://localhost** | The app (accept the self-signed certificate warning) |
| http://localhost:8081 | phpMyAdmin |

> The bundled TLS certificate is self-signed, so your browser will warn the
> first time — choose **Advanced → Proceed**. This is expected for a local lab.

To stop: `Ctrl-C`, or `docker compose down`. To wipe everything (including the
database) and start fresh:

```bash
docker compose down -v && docker compose up --build
```

### 5. Changing ports or hostname

Everything (scheme, hostname, ports, DB credentials, JWT secret) is in
[`.env`](.env.example). The app reads `APP_SCHEME` / `APP_HOST` / `APP_PORT` to
build every URL, so editing those is all you need. After any change, re-apply
with `docker compose up -d`.

---

## Optional: run it under a real-looking domain

By default the app answers at `https://localhost`. You can instead serve it at
**`https://banksploit.com`** — the bundled certificate is issued for that name,
so the certificate name-mismatch warning disappears and the app behaves like a
real site. This is the cleanest setup for intercepting traffic with **Burp
Suite**. It is entirely optional.

1. In `.env`, set:

   ```ini
   APP_HOST=banksploit.com
   APP_PORT=443
   ```

2. Point the name at your own machine by adding this line to the hosts file
   (open the editor as **Administrator** on Windows, or use `sudo` elsewhere):

   ```
   127.0.0.1   banksploit.com
   ```

   - **Windows:** `C:\Windows\System32\drivers\etc\hosts`
   - **macOS / Linux:** `/etc/hosts`

3. Apply and browse:

   ```bash
   docker compose up -d
   ```

   Then open **https://banksploit.com**.

To revert, set `APP_HOST=localhost` back in `.env` (you can leave the hosts
entry — it's harmless) and run `docker compose up -d` again.

---

## Default credentials

| Customer ID | Password      | Role  |
|-------------|---------------|-------|
| `BS100234`  | `password123` | user (Rahul Sharma) |
| `BS100235`  | `priya@123`   | user (Priya Menon)  |
| `BS100236`  | `vikram@123`  | user (Vikram Singh) |
| `BS100237`  | `aditya@123`  | user (Aditya Rao)   |
| `BS100238`  | `1234`        | user (Ankit)        |
| `ADMIN001`  | `admin@123`   | admin (Admin User)  |

Login is two-factor: enter the Customer ID + password, then a 4-digit OTP. In
**Lab Mode** the dev OTP is shown on screen; otherwise read it from the login
API response (that's the `auth.l11` "OTP in response" vulnerability) or from the
`otp_tokens` table in phpMyAdmin.

---

## Key URLs

| Path             | What                                            |
|------------------|-------------------------------------------------|
| `/login`         | Sign in                                         |
| `/dashboard`     | Accounts + recent transactions                  |
| `/transfer`      | Fund-transfer wizard                            |
| `/beneficiaries` | Manage payees                                   |
| `/cards`         | Cards                                           |
| `/loans`         | Loan application + EMI calculator               |
| `/payments`      | Bill payments                                   |
| `/statements`    | Statements (filter / export)                    |
| `/preferences`   | User preferences (deserialization lab)          |
| `/pages?page=`   | Help pages (local file inclusion lab)           |
| `/lab`           | **Lab Mode** dashboard — vuln list, levels, CTF |
| `/inspector`     | **Request Inspector** — live request/response log |
| `/training/code` | Side-by-side vulnerable vs. secure code viewer  |
| `/admin`         | Admin panel (users, config, audit, reset DB)    |
| `/swagger-ui`    | Interactive API docs (OpenAPI 3.0)              |
| `:8081`          | phpMyAdmin                                       |

---

## How the training works

- **Levels.** Every vulnerability has a level 0–3. Set them globally or
  per-page from the Lab controls in the navbar, per-vulnerability in the Lab
  dashboard, or from the **Admin → Vuln Config** panel (with presets:
  Beginner / Intermediate / Advanced / Secure).
- **Lab Mode toggle.** Turns the yellow hint bars on/off. The per-page
  *difficulty* selector stays visible even with Lab off.
- **Hints.** Progressive (1 → 2 → 3) per vulnerability via the Lab dashboard.
- **CTF flags.** Each vuln has a flag `BANKSPLOIT{module_id_pwned}`; submit it
  in the Lab dashboard's Challenge mode.
- **Code viewer.** Click any vulnerability to see its vulnerable and secure
  source side by side, with the exact lines highlighted.
- **Request Inspector.** Every request is logged; inspect headers, bodies, and
  user-controlled fields, with hints on what to tamper.
- **Reset Database.** Admin panel button restores the clean seed state after
  you've drained accounts / dropped webshells / etc.
- **Download Vulnerable Source.** Admin panel button zips all `*_vuln.php` /
  `*_secure.php` files for offline review.

---

## Vulnerability coverage

37 vulnerabilities across two families:

- **G1–G12 — Generic web** (in a banking context): SQL injection (login &
  extraction), stored & reflected XSS, CSRF, SSRF, unrestricted file upload,
  path traversal, command injection, XXE, local file inclusion, insecure
  deserialization.
- **L1–L25 — Banking logic**: IDOR (accounts / receipts / beneficiaries),
  broken function-level authorization, mass assignment, negative-amount
  transfer, race-condition double-spend, cooling-period bypass, wizard
  step-skipping, OTP brute-force & OTP-in-response, JWT `alg:none`, predictable
  reset tokens, session fixation, account enumeration, PII in JWT, verbose
  errors, hidden API fields, rounding/salami, daily-limit bypass, loan
  parameter tampering, self-transfer cashback abuse, plaintext card data,
  session puzzling (email-only account takeover via the reset flow).

Full metadata (OWASP category, CWE, hints, flag) lives in
[`src/config/vuln_config.json`](src/config/vuln_config.json).

---

## Architecture

```
src/
  index.php            front controller + router + bootstrap
  config/              app.php, database.php, vuln_config.json
  core/                TrainingEngine, Auth, Session, CSRF, RequestLogger, Router, helpers
  modules/             auth, dashboard, statements, accounts, transfer, cards,
                       loans, payments, admin, pages, prefs, debug, misc
  training/            lab, code viewer, inspector, hints/progress/flags API
  templates/layout.php Tailwind app shell
  api/swagger.json     OpenAPI 3.0 spec
  public/              css/style.css
sql/
  01-schema.sql        schema (runs on a fresh DB volume)
  02-seed-data.sql     seed data
```

- **TrainingEngine** (singleton) reads `vuln_config.json` and every module
  branches on `getVulnLevel()` / `isVulnerable()` between vulnerable and secure
  code paths. Levels persist back to the JSON file.
- Each vuln is split into `*_vuln.php` (levels 0–2) and `*_secure.php`
  (level 3) with `// @vuln-start` / `// @fix-start` markers the code viewer parses.

---

## Troubleshooting

| Symptom | Cause & fix |
|---------|-------------|
| **Port is already allocated** (80/443/8081/3307) | Another service holds the port (IIS, Skype, a local MySQL, etc.). Stop it, or change the offending port in `.env` and run `docker compose up -d`. |
| **Browser blocks the page / "Not secure"** | Expected — the TLS cert is self-signed. Click **Advanced → Proceed to localhost (unsafe)**. |
| **`banksploit.com` doesn't load** | The hosts-file entry is missing or the editor wasn't run as Administrator/root. Re-check `127.0.0.1 banksploit.com` and that `APP_HOST=banksploit.com` in `.env`, then `docker compose up -d`. |
| **Old data / changes to `sql/` didn't take effect** | The schema and seed run **only on a fresh database volume**. Recreate it: `docker compose down -v && docker compose up --build`. |
| **Login works but pages look broken** | Hard-refresh (Ctrl-F5). The front-end assets are self-hosted; a stale cache can mismatch. |
| **Edited PHP but nothing changed** | `./src` is live-mounted, so most edits apply immediately. Only Dockerfile/compose/Apache changes need `--build`. On Windows, opcache can lag — `docker restart banksploit-app`. |
| **Need a clean slate after testing** | Use **Admin → Reset Database** in the app, or `docker compose down -v && docker compose up --build` for a full reset. |

---

## Notes & conventions

- **Line endings:** all files use **LF** (required by the PHP/Apache container).
- **No frameworks**, no Composer, no Redis — vanilla PHP by design.
- `./src` is volume-mounted, so PHP edits are live without a rebuild; only
  Dockerfile / compose / Apache changes need `--build`.
- `wkhtmltopdf` is not installed; the PDF-export command-injection lab still
  demonstrates the flaw (the injected command runs regardless).
