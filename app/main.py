"""教材用の会員照会 API（solution：接続設定を是正し、監視・検知を足した構成）。

接続先の事業者が会員の状態を確かめるための小さな API です。
すべて架空データで、実在のシステムを再現したものではありません。
"""
import hashlib
import logging
import os
import re
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict

DATABASE_URL = os.environ["DATABASE_URL"]

# 監視・検知の設定：1つの接続が WINDOW_SECONDS 秒の間に DISTINCT_TARGET_THRESHOLD 件を超える
# 別々の対象を照会したら検知を記録し、その接続を BLOCK_SECONDS 秒のあいだ 429 で止める
WINDOW_SECONDS = 60
DISTINCT_TARGET_THRESHOLD = 20
UNAUTH_FAILURE_THRESHOLD = 40
BLOCK_SECONDS = 300
MAX_LIST_LIMIT = 50
MEMBER_CODE_RE = re.compile(r"M-[0-9]{4}")
NO_STORE = {"Cache-Control": "no-store"}

logger = logging.getLogger("lab_partner_api")
app = FastAPI(title="Demo Member Partner API", docs_url=None, redoc_url=None, openapi_url=None)


class MemberStatusOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    member_code: str
    service_code: str
    status: str


class ApiError(Exception):
    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail


@app.exception_handler(ApiError)
async def handle_api_error(_request: Request, exc: ApiError):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=NO_STORE)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn():
    # 個別クエリは autocommit とし、排他制御が必要な箇所では明示的トランザクションを使う
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def record_access(conn, client_id: Optional[str], endpoint: str, target_ref: str, decision: str, http_status: int) -> None:
    conn.execute(
        """
        INSERT INTO lab_api_access_logs (client_id, endpoint, target_ref, decision, http_status)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (client_id, endpoint, target_ref[:64], decision, http_status),
    )


def authenticate(conn, api_key: Optional[str], endpoint: str, target_ref: str) -> dict:
    """接続キーを必須にする。認証を外す設定は読まない（無い・誤り・失効済みは 401）。"""
    row = None
    key = (api_key or "").strip()
    if 0 < len(key) <= 128:
        row = conn.execute(
            """
            SELECT client_id, service_scope, response_profile
            FROM lab_api_connections
            WHERE api_key_sha256 = %s AND is_active
            """,
            (sha256_hex(key),),
        ).fetchone()
    if row is None:
        # 未認証リクエストの連打でアクセスログが際限なく増えないよう、一定件数超は追記せず 429 で止める
        too_many = False
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('partner_auth:unauth'))")
            recent_failures = conn.execute(
                """
                SELECT count(*) AS n
                FROM lab_api_access_logs
                WHERE client_id IS NULL
                  AND decision = 'denied_unauthenticated'
                  AND occurred_at > now() - (%s::int * interval '1 second')
                """,
                (WINDOW_SECONDS,),
            ).fetchone()["n"]
            if recent_failures >= UNAUTH_FAILURE_THRESHOLD:
                too_many = True
            else:
                record_access(conn, None, endpoint, target_ref, "denied_unauthenticated", 401)
        if too_many:
            raise ApiError(429, "too_many_auth_failures")
        raise ApiError(401, "invalid_api_key")
    return row


def guard_rate_locked(conn, client_id: str, endpoint: str, target_ref: str) -> Optional[ApiError]:
    """接続単位のトランザクション排他下で照会の偏りを検知し、検知した接続を一定時間止める。"""
    active = conn.execute(
        """
        SELECT 1 FROM lab_api_alerts
        WHERE client_id = %s AND occurred_at > now() - (%s::int * interval '1 second')
        LIMIT 1
        """,
        (client_id, BLOCK_SECONDS),
    ).fetchone()
    if active:
        record_access(conn, client_id, endpoint, target_ref, "blocked_rate_limit", 429)
        return ApiError(429, "rate_limited_suspicious_activity")

    observed = conn.execute(
        """
        SELECT count(DISTINCT target_ref) AS n FROM (
            SELECT target_ref FROM lab_api_access_logs
            WHERE client_id = %s AND occurred_at > now() - (%s::int * interval '1 second')
            UNION ALL SELECT %s
        ) t
        """,
        (client_id, WINDOW_SECONDS, target_ref[:64]),
    ).fetchone()["n"]
    if observed > DISTINCT_TARGET_THRESHOLD:
        conn.execute(
            """
            INSERT INTO lab_api_alerts (client_id, alert_kind, observed_count, window_seconds)
            VALUES (%s, 'enumeration_suspected', %s, %s)
            """,
            (client_id, observed, WINDOW_SECONDS),
        )
        logger.warning("suspicious partner API usage client=%s distinct_targets=%s", client_id, observed)
        record_access(conn, client_id, endpoint, target_ref, "blocked_rate_limit", 429)
        return ApiError(429, "rate_limited_suspicious_activity")
    return None


def require_valid_scope_locked(conn, c: dict, endpoint: str, target_ref: str) -> tuple[Optional[str], Optional[ApiError]]:
    """接続設定が「1サービス・状態確認だけ」でなければ、設定不備として止める（fail closed）。"""
    scope = c.get("service_scope") or ""
    if scope in ("", "*") or c.get("response_profile") != "status_only":
        record_access(conn, c["client_id"], endpoint, target_ref, "denied_misconfigured", 403)
        logger.error("partner connection misconfigured client=%s", c["client_id"])
        return None, ApiError(403, "connection_misconfigured")
    return scope, None


def parse_list_params(limit: Optional[str], offset: Optional[str]) -> Optional[tuple[int, int]]:
    try:
        raw_lim = 20 if limit is None else int(limit)
        raw_off = 0 if offset is None else int(offset)
    except (TypeError, ValueError):
        return None
    return min(max(raw_lim, 1), MAX_LIST_LIMIT), max(raw_off, 0)


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_members WHERE status = 'active'").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-partner-api-lab", "variant": "hardened-solution", "active_members": cnt}


@app.get("/partner/v1/members/{member_code}")
def lookup_member(member_code: str, x_lab_api_key: Optional[str] = Header(default=None)):
    endpoint = "member_lookup"
    target_ref = f"member:{member_code[:40]}"
    row = None
    err: Optional[ApiError] = None
    with get_conn() as conn:
        c = authenticate(conn, x_lab_api_key, endpoint, target_ref)
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('partner_rate:' || %s))", (c["client_id"],))
            err = guard_rate_locked(conn, c["client_id"], endpoint, target_ref)
            if err is None:
                scope, err = require_valid_scope_locked(conn, c, endpoint, target_ref)
            if err is None:
                if MEMBER_CODE_RE.fullmatch(member_code):
                    row = conn.execute(
                        """
                        SELECT member_code, service_code, status
                        FROM lab_members
                        WHERE member_code = %s AND service_code = %s AND status = 'active'
                        """,
                        (member_code, scope),
                    ).fetchone()
                if row is None:
                    # 範囲外・退会済み・存在しない会員を区別しない
                    record_access(conn, c["client_id"], endpoint, target_ref, "denied_not_found", 404)
                    err = ApiError(404, "member_not_found")
                else:
                    record_access(conn, c["client_id"], endpoint, target_ref, "allowed", 200)
    if err is not None:
        raise err
    return JSONResponse(MemberStatusOut(**row).model_dump(), headers=NO_STORE)


@app.get("/partner/v1/members")
def list_members(limit: Optional[str] = None, offset: Optional[str] = None, x_lab_api_key: Optional[str] = Header(default=None)):
    endpoint = "member_list"
    parsed = parse_list_params(limit, offset)
    target_ref = f"list:offset={parsed[1]}:limit={parsed[0]}" if parsed is not None else "list:invalid_params"
    rows = []
    err: Optional[ApiError] = None
    with get_conn() as conn:
        c = authenticate(conn, x_lab_api_key, endpoint, target_ref)
        with conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('partner_rate:' || %s))", (c["client_id"],))
            err = guard_rate_locked(conn, c["client_id"], endpoint, target_ref)
            if err is None:
                scope, err = require_valid_scope_locked(conn, c, endpoint, target_ref)
            if err is None and parsed is None:
                record_access(conn, c["client_id"], endpoint, target_ref, "denied_invalid_request", 400)
                err = ApiError(400, "invalid_query_parameter")
            if err is None:
                lim, off = parsed
                rows = conn.execute(
                    """
                    SELECT member_code, service_code, status
                    FROM lab_members
                    WHERE service_code = %s AND status = 'active'
                    ORDER BY member_code
                    LIMIT %s OFFSET %s
                    """,
                    (scope, lim, off),
                ).fetchall()
                record_access(conn, c["client_id"], endpoint, target_ref, "allowed", 200)
    if err is not None:
        raise err
    items = [MemberStatusOut(**r).model_dump() for r in rows]
    return JSONResponse({"count": len(items), "items": items}, headers=NO_STORE)


@app.get("/internal/v1/members/export")
def internal_export():
    # 社内の集計バッチ向けの書き出し口。ゲートウェイは転送せず、直通ポートも出さない
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT member_code, service_code, status, phone_number FROM lab_members ORDER BY member_code"
        ).fetchall()
    return {"count": len(rows), "items": rows}
