#!/usr/bin/env bash
# The LLM-gateway proof (docs/design/LLM-GATEWAY-GUARD.md): build the gateway, start LiteLLM, Portkey and a scripted
# model, run the scenarios, then stop the Xtrom gateway and check both fail closed. Needs Docker and python3.
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose -f compose.yaml "$@"; }
trap 'dc logs gateway --no-color | grep -E "AUDIT|LLM guard" | tail -40 || true; dc down -v >/dev/null 2>&1 || true' EXIT
dc up -d --build --quiet-pull
for i in $(seq 1 90); do
  if curl -fsS http://127.0.0.1:4000/health/liveliness >/dev/null 2>&1 && curl -fsS http://127.0.0.1:8787/ >/dev/null 2>&1; then break; fi
  sleep 2
done
python3 e2e.py
# Every decision the gateway made says which LLM gateway it came through.
AUDIT=$(dc logs gateway --no-color | grep 'AUDIT ' || true)
echo "$AUDIT" | grep -q '"integration":"litellm"' || { echo "FAIL no decision recorded as integration litellm"; exit 1; }
echo "$AUDIT" | grep -q '"integration":"portkey"' || { echo "FAIL no decision recorded as integration portkey"; exit 1; }
echo "PASS decisions name the gateway they came through"
dc stop gateway
python3 e2e.py --down
