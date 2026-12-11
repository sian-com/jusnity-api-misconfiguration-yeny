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
    # 拒否の記録が例外でロールバックされないよう autocommit にする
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
        record_access(conn, None, endpoint, target_ref, "denied_unauthenticated", 401)
        raise ApiError(401, "invalid_api_key")
    return row


def guard_rate(conn, client_id: str, endpoint: str, target_ref: str) -> None:
    """接続ごとの照会の偏りを検知し、検知した接続を一定時間止める。"""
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
        raise ApiError(429, "rate_limited_suspicious_activity")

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
        raise ApiError(429, "rate_limited_suspicious_activity")


def require_valid_scope(conn, c: dict, endpoint: str, target_ref: str) -> str:
    """接続設定が「1サービス・状態確認だけ」でなければ、設定不備として止める（fail closed）。"""
    scope = c.get("service_scope") or ""
    if scope in ("", "*") or c.get("response_profile") != "status_only":
        record_access(conn, c["client_id"], endpoint, target_ref, "denied_misconfigured", 403)
        logger.error("partner connection misconfigured client=%s", c["client_id"])
        raise ApiError(403, "connection_misconfigured")
    return scope


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_members WHERE status = 'active'").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-partner-api-lab", "variant": "hardened-solution", "active_members": cnt}


@app.get("/partner/v1/members/{member_code}")
def lookup_member(member_code: str, x_lab_api_key: Optional[str] = Header(default=None)):
    endpoint = "member_lookup"
    target_ref = f"member:{member_code[:40]}"
    with get_conn() as conn:
        c = authenticate(conn, x_lab_api_key, endpoint, target_ref)
        guard_rate(conn, c["client_id"], endpoint, target_ref)
        scope = require_valid_scope(conn, c, endpoint, target_ref)
        row = None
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
            raise ApiError(404, "member_not_found")
        record_access(conn, c["client_id"], endpoint, target_ref, "allowed", 200)
    return JSONResponse(MemberStatusOut(**row).model_dump(), headers=NO_STORE)


@app.get("/partner/v1/members")
def list_members(limit: int = 20, offset: int = 0, x_lab_api_key: Optional[str] = Header(default=None)):
    endpoint = "member_list"
    lim = min(max(limit, 1), MAX_LIST_LIMIT)
    off = max(offset, 0)
    target_ref = f"list:offset={off}:limit={lim}"
    with get_conn() as conn:
        c = authenticate(conn, x_lab_api_key, endpoint, target_ref)
        guard_rate(conn, c["client_id"], endpoint, target_ref)
        scope = require_valid_scope(conn, c, endpoint, target_ref)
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
