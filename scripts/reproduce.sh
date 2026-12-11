#!/usr/bin/env bash
# main（設定不備のある構成）で、4つの設定不備が実際に効いていることを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23220}"
DIRECT_PORT="${LAB_DIRECT_PORT:-23221}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-partner-api-lab"
KEY_ALPHA="lab_partner_alpha_demo"
KEY_BRAVO="lab_partner_bravo_demo"
KEY_RETIRED="lab_partner_retired_demo"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# get <出力ファイル> <パス> [API キー] → HTTP 状態を標準出力へ
get() {
  if [[ $# -ge 3 ]]; then
    curl -s -o "$1" -w '%{http_code}' -m 5 -H "X-Lab-Api-Key: $3" "${BASE_URL}$2" || echo "000"
  else
    curl -s -o "$1" -w '%{http_code}' -m 5 "${BASE_URL}$2" || echo "000"
  fi
}

psql_value() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    status_rc=0
    printf '%s' "$resp" | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if d.get("service") == sys.argv[1]:
    if d.get("variant") == "vulnerable-main":
        sys.exit(0)
    sys.exit(2)
sys.exit(1)
' "$SERVICE_ID" 2>/dev/null || status_rc=$?
    if [[ "$status_rc" -eq 0 ]]; then
      ready_ok=1
      break
    elif [[ "$status_rc" -eq 2 ]]; then
      fail "${SERVICE_ID} responded with unexpected variant (expected vulnerable-main): ${resp}"
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (vulnerable-main) did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

echo "=== [1] Connection auth setting: partner API answers without a valid key ==="
for spec in "none:" "bad:invalid_key_for_lab" "retired:${KEY_RETIRED}"; do
  kind="${spec%%:*}"
  key="${spec#*:}"
  if [[ "$kind" == "none" ]]; then
    code="$(get "$TMP_DIR/l1.json" "/partner/v1/members/M-1001")"
  else
    code="$(get "$TMP_DIR/l1.json" "/partner/v1/members/M-1001" "$key")"
  fi
  [[ "$code" == "200" ]] || fail "expected 200 for ${kind} key on vulnerable main, got ${code}"
  python3 - "$TMP_DIR/l1.json" "$kind" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("member_code") != "M-1001" or d.get("phone_number") != "090-0000-0001":
    sys.exit(f"FAIL: {sys.argv[2]} key did not return M-1001 with phone number: {d}")
PY
done
echo "REPRODUCED [1]: missing / invalid / revoked API keys all returned member M-1001 with its phone number."

echo "=== [2] Connection scope setting: a valid key reads other services, withdrawn members, and phone numbers ==="
code="$(get "$TMP_DIR/other.json" "/partner/v1/members/M-1007" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_alpha -> M-1007 (svc_c), got ${code}"
code="$(get "$TMP_DIR/withdrawn.json" "/partner/v1/members/M-1003" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_alpha -> withdrawn M-1003, got ${code}"
code="$(get "$TMP_DIR/list.json" "/partner/v1/members?limit=1000" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_alpha list, got ${code}"
python3 - "$TMP_DIR/other.json" "$TMP_DIR/withdrawn.json" "$TMP_DIR/list.json" <<'PY'
import json, pathlib, sys
other, withdrawn, lst = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
if other.get("service_code") != "svc_c" or other.get("phone_number") != "090-0000-0007":
    sys.exit(f"FAIL: cross-service lookup not reproduced: {other}")
if withdrawn.get("status") != "withdrawn" or withdrawn.get("phone_number") != "090-0000-0003":
    sys.exit(f"FAIL: withdrawn lookup not reproduced: {withdrawn}")
items = lst.get("items") or []
services = {x.get("service_code") for x in items}
phones = [x.get("phone_number") for x in items if x.get("phone_number")]
if len(items) != 12 or services != {"svc_a", "svc_b", "svc_c", "svc_d"} or len(phones) != 12:
    sys.exit(f"FAIL: bulk list not reproduced: count={len(items)} services={services} phones={len(phones)}")
if not any(x.get("status") == "withdrawn" for x in items):
    sys.exit("FAIL: bulk list did not include withdrawn members")
PY
echo "REPRODUCED [2]: partner_alpha read another service's member, a withdrawn member, and all 12 phone numbers in one list call."

echo "=== [3] Route exposure setting: internal export via gateway and direct API port ==="
code="$(get "$TMP_DIR/export.json" "/internal/v1/members/export")"
[[ "$code" == "200" ]] || fail "expected 200 for /internal/v1/members/export via gateway, got ${code}"
python3 - "$TMP_DIR/export.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items") or []
if len(items) != 12 or not all(str(x.get("phone_number", "")).startswith("090-0000-00") for x in items):
    sys.exit(f"FAIL: internal export not reproduced: {d}")
PY
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || true)"
if ! printf '%s' "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] else 1)' "$SERVICE_ID" 2>/dev/null; then
  fail "expected direct API port ${DIRECT_PORT} to serve ${SERVICE_ID}"
fi
echo "REPRODUCED [3]: /internal/v1/members/export returned 12 phone numbers through the gateway, and direct port ${DIRECT_PORT} is open."

echo "=== [4] Monitoring: rapid enumeration by one connection is neither recorded nor stopped ==="
pre_logs="$(psql_value "SELECT count(*) FROM lab_api_access_logs;")"
pre_alerts="$(psql_value "SELECT count(*) FROM lab_api_alerts;")"
[[ "$pre_logs" =~ ^[0-9]+$ && "$pre_alerts" =~ ^[0-9]+$ ]] || fail "could not read log/alert counts (logs=${pre_logs} alerts=${pre_alerts})"
for i in $(seq 1 30); do
  code_n="$(printf 'M-2%03d' "$i")"
  code="$(get "$TMP_DIR/enum.json" "/partner/v1/members/${code_n}" "$KEY_BRAVO")"
  [[ "$code" == "404" ]] || fail "expected 404 for nonexistent ${code_n} on vulnerable main (no throttling), got ${code}"
done
code="$(get "$TMP_DIR/after.json" "/partner/v1/members/M-1004" "$KEY_BRAVO")"
[[ "$code" == "200" ]] || fail "expected partner_bravo to keep reading after 30 enumerations, got ${code}"
post_logs="$(psql_value "SELECT count(*) FROM lab_api_access_logs;")"
post_alerts="$(psql_value "SELECT count(*) FROM lab_api_alerts;")"
if [[ "$post_logs" != "$pre_logs" || "$post_alerts" != "$pre_alerts" ]]; then
  fail "expected no new access logs/alerts on vulnerable main (logs ${pre_logs}->${post_logs}, alerts ${pre_alerts}->${post_alerts})"
fi
echo "REPRODUCED [4]: 30 rapid lookups by partner_bravo were not throttled, and access logs / alerts stayed at ${post_logs} / ${post_alerts}."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
