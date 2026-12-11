"""教材用の会員照会 API（main：接続設定に不備がある構成）。

接続先の事業者が会員の状態を確かめるための小さな API です。
すべて架空データで、実在のシステムを再現したものではありません。
"""
import hashlib
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
# 設定不備（教材用）：検証のために一時的に切った認証モードが、そのまま構成に残っている
AUTH_MODE = os.environ.get("LAB_PARTNER_AUTH_MODE", "required")

app = FastAPI(title="Demo Member Partner API")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def resolve_connection(conn, api_key: Optional[str]) -> dict:
    if api_key:
        # 失効フラグ（is_active）を見ていない
        row = conn.execute(
            "SELECT client_id, service_scope, response_profile FROM lab_api_connections WHERE api_key_sha256 = %s",
            (sha256_hex(api_key.strip()),),
        ).fetchone()
        if row:
            return row
    if AUTH_MODE == "off":
        # 認証なしの呼び出しも「全サービス・全項目」の既定接続として受け付けてしまう
        return {"client_id": "anonymous", "service_scope": "*", "response_profile": "full"}
    raise HTTPException(status_code=401, detail="invalid_api_key")


def shape(row: dict, profile: str) -> dict:
    out = {"member_code": row["member_code"], "service_code": row["service_code"], "status": row["status"]}
    if profile == "full":
        out["phone_number"] = row["phone_number"]
    return out


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_members").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-partner-api-lab", "variant": "vulnerable-main", "members_seeded": cnt}


@app.get("/partner/v1/members/{member_code}")
def lookup_member(member_code: str, x_lab_api_key: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        c = resolve_connection(conn, x_lab_api_key)
        sql = "SELECT member_code, service_code, status, phone_number FROM lab_members WHERE member_code = %s"
        params: list = [member_code]
        if c["service_scope"] != "*":
            sql += " AND service_code = %s"
            params.append(c["service_scope"])
        # 退会済み会員も対象から外していない
        row = conn.execute(sql, params).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="member_not_found")
    return shape(row, c["response_profile"])


@app.get("/partner/v1/members")
def list_members(limit: int = 100, offset: int = 0, x_lab_api_key: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        c = resolve_connection(conn, x_lab_api_key)
        sql = "SELECT member_code, service_code, status, phone_number FROM lab_members"
        params: list = []
        if c["service_scope"] != "*":
            sql += " WHERE service_code = %s"
            params.append(c["service_scope"])
        # 件数の上限が無く、1回で台帳を丸ごと取り出せる
        sql += " ORDER BY member_code LIMIT %s OFFSET %s"
        params += [limit, offset]
        rows = conn.execute(sql, params).fetchall()
    items = [shape(r, c["response_profile"]) for r in rows]
    return {"count": len(items), "items": items}


@app.get("/internal/v1/members/export")
def internal_export():
    # 社内の集計バッチ向けの書き出し口（ゲートウェイの外へ出す想定ではない）
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT member_code, service_code, status, phone_number FROM lab_members ORDER BY member_code"
        ).fetchall()
    return {"count": len(rows), "items": rows}
