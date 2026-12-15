#!/bin/sh
# Starts PhishGuard. Hosts such as Render set PORT; the default is 3000.
set -e
PORT="${PORT:-3000}"
DATA_DIR="$(dirname "${PHISHGUARD_DATABASE_PATH:-/app/data/phishguard.db}")"
mkdir -p "$DATA_DIR"
if [ "$(id -u)" = "0" ]; then
  # A freshly mounted volume is owned by root. Hand it to the app user, then drop privileges.
  chown -R app:app "$DATA_DIR" 2>/dev/null || true
  exec setpriv --reuid=app --regid=app --init-groups -- \
    python -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT" --no-proxy-headers "$@"
fi
exec python -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT" --no-proxy-headers "$@"
