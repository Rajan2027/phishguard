# Deploying PhishGuard

PhishGuard is one Python web service plus a SQLite database file. It needs a host that runs a Docker container and keeps a small **persistent disk**. Vercel and Cloudflare do not fit without rewriting the database layer, and free tiers that lose files on restart would erase your indicators, reports and accounts.

## Before you start

- **Cost.** At the time of writing, both options below charge for permanent storage. Check the current prices before you choose.
  - Render: persistent disks need a paid instance. Disk storage was listed at $0.25 per GB per month, plus the instance price. See render.com/pricing.
  - Fly.io: volumes were listed at $0.15 per GB per month, plus Machine time. New accounts get only a short trial. See fly.io/pricing.
  - A 1 GB disk is plenty for years of reports and indicators.
- **One instance only.** SQLite lives on one disk, and the rate limiter and alert loop live in one process. Do not scale to several instances.
- **Keep secrets out of GitHub.** Set them in the host's dashboard, never in a committed file.

## Option A: Render

1. Push this project to GitHub (done for `Rajan2027/phishguard`).
2. In Render choose **New**, then **Blueprint**, and select the repository. It reads `render.yaml` at the repository root.
3. When asked, fill in the settings marked "sync: false": `OPERATOR_NAME`, `OPERATOR_CONTACT`, and optionally `ALLOWED_HOSTS` and `NOTIFY_WEBHOOK_URL`. Render generates `PHISHGUARD_ADMIN_TOKEN` for you.
4. Approve the plan. The blueprint uses a paid Starter instance with a 1 GB disk at `/app/data`.
5. When the deploy finishes, open `https://<your-service>.onrender.com/healthz`. You should see `{"status":"healthy",...}`.
6. Read the admin token in the service's **Environment** tab and use it in the console at `/dashboard`.

## Option B: Fly.io

Install the Fly command line tool, then from the `server` folder:

```
fly auth login
fly launch --no-deploy --copy-config      # choose a unique app name when asked
fly volumes create phishguard_data --size 1 --region bom
fly secrets set PHISHGUARD_ADMIN_TOKEN="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')"
fly secrets set OPERATOR_NAME="Your Name" OPERATOR_CONTACT="you@example.com"
fly deploy
fly scale count 1
```

Run `fly platform regions` to confirm the `bom` (Mumbai) region code, or pick another one. Open `https://<app-name>.fly.dev/healthz` to check it.

## Settings that matter in production

| Setting | Value | Why |
|---|---|---|
| `PHISHGUARD_ADMIN_TOKEN` | long random secret | Protects the admin console and admin API |
| `AUTH_COOKIE_SECURE` | `true` | Session cookies only over HTTPS (set in both configs) |
| `TRUSTED_PROXY_COUNT` | `1` | The host's proxy sits in front of the app, so the rate limiter can see real visitor addresses. Leave `0` if the app is reachable directly |
| `ALLOWED_HOSTS` | your own domain, if you add one | The `onrender.com` and `fly.dev` names are allowed automatically |
| `OPERATOR_NAME`, `OPERATOR_CONTACT` | you | Shown on the Terms and Privacy pages |
| `NOTIFY_WEBHOOK_URL` | Discord, Slack or ntfy address | Optional alerts when someone uses the site |

## After the first deploy

1. Open `/healthz`, then the home page, `/privacy` and `/terms`.
2. Open `/dashboard`, connect with the admin token, and add one test indicator.
3. Check that domain on the home page. It should show the red warning state.
4. Build the extension against your live address and load it in Chrome:
   ```
   npm run build -- --api https://<your-live-address>
   ```
5. If alerts are on, open the home page in a normal browser and wait a few seconds for the message.

## Backups

The whole database is one file, `/app/data/phishguard.db`. Render snapshots disks daily and Fly takes daily volume snapshots, but both say you should keep your own copy of data you cannot lose. Download the file now and then, or use the console to export what matters.

## Other hosts

Any host that runs a Docker image and mounts a persistent volume at `/app/data` works, including a small VPS. Use `server/docker-compose.yml` there, put a reverse proxy with HTTPS in front, and set `TRUSTED_PROXY_COUNT=1`.

## What has and has not been tested

Tested: the startup script (volume ownership, dropping to a normal user, `PORT`), health checks with an internal Host header, host filtering, the client address logic, and all 45 server tests, including from a clean checkout. **Not tested:** building the image with Docker, or a real deploy on Render or Fly.io. If a deploy fails, send me the log.
