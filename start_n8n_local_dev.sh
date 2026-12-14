#!/bin/zsh
# Local-only HTTP launcher for this development machine.
# Secure cookies are disabled only for this process because localhost is plain HTTP.
# The listener is explicitly loopback-only; use HTTPS for any remote/LAN access.
set -euo pipefail

N8N_BIN="/Users/aditi/.npm/_npx/a8a7eec953f1f314/node_modules/n8n/bin/n8n"
PORT=5678

if [[ ! -x "$N8N_BIN" ]]; then
  print -u2 "Existing n8n installation was not found at the configured path."
  exit 1
fi

LISTENERS="$(/usr/sbin/lsof -nP -iTCP:${PORT} -sTCP:LISTEN -t 2>/dev/null | sort -u || true)"
if [[ -n "$LISTENERS" ]]; then
  print -u2 "Port ${PORT} already has a listener (PID(s): ${LISTENERS}); refusing to start a duplicate."
  exit 1
fi

export N8N_PROTOCOL=http
export N8N_HOST=localhost
export N8N_PORT=${PORT}
export N8N_LISTEN_ADDRESS=127.0.0.1
export N8N_SECURE_COOKIE=false

exec "$N8N_BIN" start
