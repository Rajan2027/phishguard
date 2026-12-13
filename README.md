# PhishGuard

PhishGuard is a Manifest V3 browser extension with a FastAPI threat-intelligence service. The extension performs its main URL and page analysis locally. Optional server features include a privacy-preserving hash-prefix blocklist confirmation, domain registration-age lookup, and user-submitted feedback.

## Requirements

- Node.js 22.22.2 or newer (see `package.json`)
- Python 3.10 or newer (Python 3.12 recommended)
- Chrome or Chromium for extension testing

## Backend setup (Windows PowerShell)

```powershell
cd server
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate a new admin token; do not reuse a token from an earlier project archive:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put the generated value in `server/.env` as `PHISHGUARD_ADMIN_TOKEN`. Keep `.env` private and out of ZIP files and source control. Configure `CORS_ORIGINS` and `ALLOWED_HOSTS` for the actual deployment. For local development, run from the repository root:

```powershell
python -m uvicorn app.main:app --reload --app-dir .\server --host 127.0.0.1 --port 3000
```

## Extension setup

Open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and select the project folder. The development API origin is `http://localhost:3000`.

## Tests

```powershell
npm ci
npm test
npm run test:perf
npm run test:fuzz
```

Backend tests:

```powershell
cd server
python -m pytest -q
```

## Domain-age privacy

Domain-age lookup is off by default. When enabled, the extension sends registrable domain names to `POST /v1/age`; the backend queries the public RDAP bootstrap service. RDAP providers receive the queried domain and the backend server's network address. See `store/PRIVACY.md` and `server/README.md`; complete the policy placeholders before public release.

## Security notes

- Never put the admin token in the extension or commit `server/.env`.
- Rotate any admin token that was included in a shared archive.
- Use HTTPS for a remotely hosted API.
- The in-memory rate limiter is single-process only; use a shared limiter such as Redis for multiple workers.
- The RDAP endpoint is a supplementary age signal, not a phishing verdict.
- This repository is not security-certified; run the full browser E2E and deployment tests before release.
