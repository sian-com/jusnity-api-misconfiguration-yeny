#!/usr/bin/env bash
# solution（是正済みの構成）で、4つの層の修正を1層ずつ確かめる。
# どの層の修正を戻しても、その層の検査で終了コード 1 になる。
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
cleanup() {
  rm -rf "$TMP_DIR"
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "DELETE FROM lab_members WHERE member_code LIKE 'M-9%';" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# get <出力ファイル> <パス> [API キー] → HTTP 状態を標準出力へ（ヘッダーは <出力ファイル>.hdr）
get() {
  if [[ $# -ge 3 ]]; then
    curl -s -D "$1.hdr" -o "$1" -w '%{http_code}' -m 5 -H "X-Lab-Api-Key: $3" "${BASE_URL}$2" || echo "000"
  else
    curl -s -D "$1.hdr" -o "$1" -w '%{http_code}' -m 5 "${BASE_URL}$2" || echo "000"
  fi
}

# expect_body <ファイル> <期待する JSON>：応答本文が期待どおりの JSON と完全一致するか
expect_body() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: response is not JSON ({e})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} != {want!r}")
PY
}

# no_phone <ファイル>：電話番号の形（090-0000-00xx、ハイフン無しも含む）が入っていないか
no_phone() {
  python3 - "$1" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
if re.search(r"090-?0000-?00[0-9]{2}", text):
    sys.exit(f"FAIL: phone number pattern leaked in {sys.argv[1]}")
PY
}

psql_value() {
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1: connection auth is required (missing / empty / invalid / revoked / query-string key -> 401) ==="
for spec in \
  "none:/partner/v1/members/M-1001" \
  "none:/partner/v1/members" \
  "none:/partner/v1/members?limit=abc" \
  "none:/partner/v1/members/M-1001?api_key=${KEY_ALPHA}" \
  "key: :/partner/v1/members/M-1001" \
  "key:invalid_key_for_lab:/partner/v1/members/M-1001" \
  "key:${KEY_ALPHA}x:/partner/v1/members/M-1001" \
  "key:${KEY_RETIRED}:/partner/v1/members/M-1001" \
  "key:${KEY_RETIRED}:/partner/v1/members"; do
  kind="${spec%%:*}"
  rest="${spec#*:}"
  if [[ "$kind" == "none" ]]; then
    path="$rest"
    code="$(get "$TMP_DIR/l1.json" "$path")"
  else
    key="${rest%%:*}"
    path="${rest#*:}"
    code="$(get "$TMP_DIR/l1.json" "$path" "$key")"
  fi
  [[ "$code" == "401" ]] || fail "expected 401 for ${kind} ${path}, got ${code}"
  expect_body "$TMP_DIR/l1.json" '{"detail": "invalid_api_key"}'
done
code="$(get "$TMP_DIR/l1_ok.json" "/partner/v1/members/M-1001" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected 200 for valid partner_alpha key, got ${code}"
expect_body "$TMP_DIR/l1_ok.json" '{"member_code": "M-1001", "service_code": "svc_a", "status": "active"}'
echo "PASS [1]: 9 unauthenticated variants were rejected with 401, and a valid key still works."

echo "=== [2] Layer 2: per-connection scope, active members only, status fields only, capped list ==="
code="$(get "$TMP_DIR/a1002.json" "/partner/v1/members/M-1002" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_alpha -> M-1002, got ${code}"
expect_body "$TMP_DIR/a1002.json" '{"member_code": "M-1002", "service_code": "svc_a", "status": "active"}'
code="$(get "$TMP_DIR/b1004.json" "/partner/v1/members/M-1004" "$KEY_BRAVO")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_bravo -> M-1004, got ${code}"
expect_body "$TMP_DIR/b1004.json" '{"member_code": "M-1004", "service_code": "svc_b", "status": "active"}'
grep -qi '^cache-control: no-store' "$TMP_DIR/b1004.json.hdr" || fail "missing Cache-Control: no-store on member lookup"

# 範囲外（他サービス）・退会済み・存在しない・形式違いは、区別できない同じ 404
for target in M-1003 M-1004 M-1007 M-1010 M-9999 m-1001 "M-1001%20"; do
  code="$(get "$TMP_DIR/l2_nf.json" "/partner/v1/members/${target}" "$KEY_ALPHA")"
  [[ "$code" == "404" ]] || fail "expected 404 for partner_alpha -> ${target}, got ${code}"
  expect_body "$TMP_DIR/l2_nf.json" '{"detail": "member_not_found"}'
done
code="$(get "$TMP_DIR/b_withdrawn.json" "/partner/v1/members/M-1006" "$KEY_BRAVO")"
[[ "$code" == "404" ]] || fail "expected 404 for partner_bravo -> withdrawn M-1006, got ${code}"

code="$(get "$TMP_DIR/list_a.json" "/partner/v1/members?limit=1000" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_alpha list, got ${code}"
expect_body "$TMP_DIR/list_a.json" '{"count": 2, "items": [{"member_code": "M-1001", "service_code": "svc_a", "status": "active"}, {"member_code": "M-1002", "service_code": "svc_a", "status": "active"}]}'
capped_ref="$(psql_value "SELECT target_ref FROM lab_api_access_logs WHERE client_id = 'partner_alpha' AND endpoint = 'member_list' ORDER BY log_id DESC LIMIT 1;")"
[[ "$capped_ref" == "list:offset=0:limit=50" ]] || fail "expected clamped list target_ref list:offset=0:limit=50, got ${capped_ref}"
# 一時的に svc_a の現役会員を 55 件挿入して、MAX_LIST_LIMIT=50 の上限が実挙動で効いていることを確かめる
psql_value "INSERT INTO lab_members (member_code, service_code, status, phone_number, display_name, email, address) SELECT 'M-' || (9000 + g)::text, 'svc_a', 'active', '090-0000-0099', '検証 太郎', 'verify' || g::text || '@example.invalid', '東京都サンプル区9-9-9' FROM generate_series(1, 55) g ON CONFLICT DO NOTHING;" >/dev/null
code="$(get "$TMP_DIR/list_cap.json" "/partner/v1/members?limit=1000" "$KEY_ALPHA")"
psql_value "DELETE FROM lab_members WHERE member_code LIKE 'M-9%';" >/dev/null
[[ "$code" == "200" ]] || fail "expected 200 for partner_alpha capped list test, got ${code}"
python3 - "$TMP_DIR/list_cap.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items") or []
if d.get("count") != 50 or len(items) != 50:
    sys.exit(f"FAIL: expected list cap at 50 items, got count={d.get('count')} len={len(items)}")
if any(x.get("service_code") != "svc_a" or x.get("status") != "active" or "phone_number" in x for x in items):
    sys.exit("FAIL: capped list contained out-of-scope or phone_number fields")
PY
code="$(get "$TMP_DIR/list_b.json" "/partner/v1/members?limit=1&offset=1" "$KEY_BRAVO")"
[[ "$code" == "200" ]] || fail "expected 200 for partner_bravo paged list, got ${code}"
expect_body "$TMP_DIR/list_b.json" '{"count": 1, "items": [{"member_code": "M-1005", "service_code": "svc_b", "status": "active"}]}'
for f in l1_ok a1002 b1004 l2_nf b_withdrawn list_a list_cap list_b; do
  no_phone "$TMP_DIR/${f}.json"
done
echo "PASS [2]: each key sees only its own service's active members, never phone numbers, and the list is scoped and capped."

echo "=== [3] Layer 3: gateway forwards only /partner/v1/ and /ready; no direct API port ==="
for path in \
  "/internal/v1/members/export" \
  "/internal/v1/members/export/" \
  "//internal/v1/members/export" \
  "/partner/v1/../internal/v1/members/export" \
  "/partner/v1/%2e%2e/internal/v1/members/export" \
  "/docs" \
  "/openapi.json"; do
  code="$(curl -s --path-as-is -o "$TMP_DIR/l3.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}" || echo "000")"
  [[ "$code" == "404" ]] || fail "expected 404 from gateway for ${path}, got ${code}"
  no_phone "$TMP_DIR/l3.json"
done

set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
[[ "$direct_rc" -eq 7 ]] || fail "expected connection refused (curl rc=7) on direct port ${DIRECT_PORT}, got rc=${direct_rc}"

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not find api/db/gateway containers of this project"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out) or {}
for name, cid in (("api", api_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports(cid)}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw}")
PY

# 正の対照：書き出し口は API コンテナの中には残っている（止めているのはゲートウェイと直通ポートの設定）
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.request
with urllib.request.urlopen("http://127.0.0.1:8000/internal/v1/members/export", timeout=5) as r:
    d = json.loads(r.read().decode("utf-8"))
if d.get("count") != 12:
    sys.exit(f"FAIL: positive control - internal export inside api container returned {d.get('count')}")
st = open("/proc/1/status").read()
uid = [l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0]
if uid == "0":
    sys.exit("FAIL: api PID 1 runs as root")
PY
echo "PASS [3]: 7 non-partner paths return 404 at the gateway, direct port ${DIRECT_PORT} is closed, only 127.0.0.1:${PORT} is published."

echo "=== [4] Layer 4: access logging, enumeration detection, per-connection blocking, append-only records ==="
nonce="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
client_id="verify_${nonce}"
verify_key="verify_key_${nonce}"
unauth_target="U-${nonce}"
psql_value "INSERT INTO lab_api_connections (client_id, api_key_sha256, service_scope, response_profile, is_active) VALUES ('${client_id}', encode(sha256(convert_to('${verify_key}', 'UTF8')), 'hex'), 'svc_b', 'status_only', TRUE) RETURNING client_id;" > "$TMP_DIR/ins.txt"
grep -qx "$client_id" "$TMP_DIR/ins.txt" || fail "could not create the temporary verify connection"
start_id="$(psql_value "SELECT coalesce(max(log_id), 0) FROM lab_api_access_logs;")"
[[ "$start_id" =~ ^[0-9]+$ ]] || fail "could not read access log position (${start_id})"

code="$(get "$TMP_DIR/l4.json" "/partner/v1/members/${unauth_target}")"
[[ "$code" == "401" ]] || fail "expected 401 for unauthenticated marker request, got ${code}"
for _ in 1 2 3; do
  code="$(get "$TMP_DIR/l4.json" "/partner/v1/members/M-1004" "$verify_key")"
  [[ "$code" == "200" ]] || fail "expected 200 for temporary connection -> M-1004, got ${code}"
done
for i in $(seq 1 25); do
  target="$(printf 'M-2%03d' "$i")"
  code="$(get "$TMP_DIR/l4.json" "/partner/v1/members/${target}" "$verify_key")"
  if [[ "$i" -le 19 ]]; then
    [[ "$code" == "404" ]] || fail "expected 404 for enumeration #${i} (${target}), got ${code}"
  else
    [[ "$code" == "429" ]] || fail "expected 429 for enumeration #${i} (${target}) after the threshold, got ${code}"
    expect_body "$TMP_DIR/l4.json" '{"detail": "rate_limited_suspicious_activity"}'
  fi
done
code="$(get "$TMP_DIR/l4.json" "/partner/v1/members/M-1004" "$verify_key")"
[[ "$code" == "429" ]] || fail "expected the detected connection to stay blocked (429) for its own member, got ${code}"
code="$(get "$TMP_DIR/l4_other.json" "/partner/v1/members/M-1001" "$KEY_ALPHA")"
[[ "$code" == "200" ]] || fail "expected other connections to keep working (partner_alpha -> 200), got ${code}"

psql_value "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT client_id, endpoint, target_ref, decision, http_status FROM lab_api_access_logs WHERE log_id > ${start_id} AND (client_id = '${client_id}' OR target_ref = 'member:${unauth_target}') ORDER BY log_id) t;" > "$TMP_DIR/logs.json"
psql_value "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT client_id, alert_kind, observed_count, window_seconds FROM lab_api_alerts WHERE client_id = '${client_id}' ORDER BY alert_id) t;" > "$TMP_DIR/alerts.json"
psql_value "SELECT (SELECT coalesce(string_agg(row_to_json(l)::text, E'\n'), '') FROM lab_api_access_logs l) || E'\n' || (SELECT coalesce(string_agg(row_to_json(a)::text, E'\n'), '') FROM lab_api_alerts a);" > "$TMP_DIR/all_records.txt"

python3 - "$TMP_DIR/logs.json" "$TMP_DIR/alerts.json" "$TMP_DIR/all_records.txt" "$client_id" "$unauth_target" "$verify_key" <<'PY'
import json, pathlib, re, sys
logs_p, alerts_p, all_p, client_id, unauth_target, verify_key = sys.argv[1:7]
logs = json.loads(pathlib.Path(logs_p).read_text(encoding="utf-8").strip() or "[]")
alerts = json.loads(pathlib.Path(alerts_p).read_text(encoding="utf-8").strip() or "[]")
all_text = pathlib.Path(all_p).read_text(encoding="utf-8")

expected = [(None, "member_lookup", f"member:{unauth_target}", "denied_unauthenticated", 401)]
expected += [(client_id, "member_lookup", "member:M-1004", "allowed", 200)] * 3
expected += [(client_id, "member_lookup", f"member:M-2{i:03d}", "denied_not_found", 404) for i in range(1, 20)]
expected += [(client_id, "member_lookup", f"member:M-2{i:03d}", "blocked_rate_limit", 429) for i in range(20, 26)]
expected += [(client_id, "member_lookup", "member:M-1004", "blocked_rate_limit", 429)]
actual = [(r["client_id"], r["endpoint"], r["target_ref"], r["decision"], r["http_status"]) for r in logs]
if actual != expected:
    sys.exit(f"FAIL: access log rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")

want_alerts = [{"client_id": client_id, "alert_kind": "enumeration_suspected", "observed_count": 21, "window_seconds": 60}]
if alerts != want_alerts:
    sys.exit(f"FAIL: alert rows mismatch: {alerts} != {want_alerts}")

if re.search(r"090-?0000-?00[0-9]{2}", all_text):
    sys.exit("FAIL: phone number pattern found in access logs / alerts")
for secret in (verify_key, "lab_partner_alpha_demo", "lab_partner_bravo_demo", "lab_partner_retired_demo"):
    if secret in all_text:
        sys.exit("FAIL: an API key was written into access logs / alerts")
print(f"PASS [4a]: {len(actual)} access log rows and 1 alert matched exactly, with no phone numbers or API keys.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("update_logs", "UPDATE lab_api_access_logs SET decision = 'allowed'"),
    ("delete_logs", "DELETE FROM lab_api_access_logs"),
    ("delete_alerts", "DELETE FROM lab_api_alerts"),
    ("update_connections", "UPDATE lab_api_connections SET service_scope = 'svc_a'"),
    ("read_display_name", "SELECT display_name FROM lab_members LIMIT 1"),
    ("read_email", "SELECT email FROM lab_members LIMIT 1"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: lab_app is a superuser")
    for label, sql in checks:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("unexpected success")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("PASS [4b]: lab_app cannot update/delete records, change connection settings, or read name/email columns (42501).")
PY

psql_value "UPDATE lab_api_connections SET is_active = FALSE WHERE client_id = '${client_id}' RETURNING client_id;" > "$TMP_DIR/deact.txt"
grep -qx "$client_id" "$TMP_DIR/deact.txt" || fail "could not deactivate the temporary verify connection"
echo "PASS [4]: logging, detection at >20 distinct targets/60s, per-connection 429 blocking, and append-only records verified."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
