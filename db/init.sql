-- 教材用の架空データベース初期化スクリプト（solution：接続設定の是正・最小権限・追記専用の記録）
-- すべて架空データです。実在の人物・会社・サービスとは関係ありません。

CREATE ROLE lab_app WITH
    LOGIN
    PASSWORD 'lab_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_portal TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

-- 架空の決済サービス4つ（会員はいずれかのサービスに属する）
CREATE TABLE lab_services (
    service_code TEXT PRIMARY KEY,
    display_name TEXT NOT NULL
);

INSERT INTO lab_services (service_code, display_name) VALUES
    ('svc_a', 'デモ決済サービスA'),
    ('svc_b', 'デモ決済サービスB'),
    ('svc_c', 'デモ決済サービスC'),
    ('svc_d', 'デモ決済サービスD');

-- 会員台帳（会員コードは教材アプリ固有の採番）
CREATE TABLE lab_members (
    member_code TEXT PRIMARY KEY,
    service_code TEXT NOT NULL REFERENCES lab_services(service_code),
    status TEXT NOT NULL CHECK (status IN ('active', 'withdrawn')),
    phone_number TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    address TEXT NOT NULL
);

INSERT INTO lab_members (member_code, service_code, status, phone_number, display_name, email, address) VALUES
    ('M-1001', 'svc_a', 'active',    '090-0000-0001', '山田 太郎', 'taro.yamada@example.invalid',   '東京都サンプル区1-1-1'),
    ('M-1002', 'svc_a', 'active',    '090-0000-0002', '佐藤 花子', 'hanako.sato@example.invalid',   '東京都サンプル区1-1-2'),
    ('M-1003', 'svc_a', 'withdrawn', '090-0000-0003', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '東京都サンプル区1-1-3'),
    ('M-1004', 'svc_b', 'active',    '090-0000-0004', '高橋 美咲', 'misaki.t@example.invalid',      '東京都サンプル区2-1-1'),
    ('M-1005', 'svc_b', 'active',    '090-0000-0005', '田中 誠',   'makoto.tanaka@example.invalid', '東京都サンプル区2-1-2'),
    ('M-1006', 'svc_b', 'withdrawn', '090-0000-0006', '伊藤 健太', 'kenta.ito@example.invalid',     '東京都サンプル区2-1-3'),
    ('M-1007', 'svc_c', 'active',    '090-0000-0007', '渡辺 彩',   'aya.watanabe@example.invalid',  '東京都サンプル区3-1-1'),
    ('M-1008', 'svc_c', 'active',    '090-0000-0008', '中村 翔',   'sho.nakamura@example.invalid',  '東京都サンプル区3-1-2'),
    ('M-1009', 'svc_c', 'withdrawn', '090-0000-0009', '小林 優',   'yu.kobayashi@example.invalid',  '東京都サンプル区3-1-3'),
    ('M-1010', 'svc_d', 'active',    '090-0000-0010', '加藤 陽菜', 'hina.kato@example.invalid',     '東京都サンプル区4-1-1'),
    ('M-1011', 'svc_d', 'active',    '090-0000-0011', '吉田 大輔', 'daisuke.y@example.invalid',     '東京都サンプル区4-1-2'),
    ('M-1012', 'svc_d', 'withdrawn', '090-0000-0012', '山本 さくら', 'sakura.y@example.invalid',    '東京都サンプル区4-1-3');

-- 接続先事業者ごとの API 接続設定
--   service_scope    : 参照してよいサービス（1接続につき1サービス）
--   response_profile : 'status_only'（会員コード・サービス・状態だけ）
--   is_active        : 失効した接続は FALSE
CREATE TABLE lab_api_connections (
    client_id TEXT PRIMARY KEY,
    api_key_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(api_key_sha256) = 64),
    -- 全サービス（'*'）や空の参照範囲は設定として受け付けない
    service_scope TEXT NOT NULL REFERENCES lab_services(service_code),
    -- 接続先に返すのは状態確認に要る項目だけ
    response_profile TEXT NOT NULL CHECK (response_profile = 'status_only'),
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

-- 是正した接続設定：1接続＝1サービス・状態確認だけ
INSERT INTO lab_api_connections (client_id, api_key_sha256, service_scope, response_profile, is_active) VALUES
    ('partner_alpha',   encode(sha256('lab_partner_alpha_demo'::bytea), 'hex'),   'svc_a', 'status_only', TRUE),
    ('partner_bravo',   encode(sha256('lab_partner_bravo_demo'::bytea), 'hex'),   'svc_b', 'status_only', TRUE),
    ('partner_retired', encode(sha256('lab_partner_retired_demo'::bytea), 'hex'), 'svc_c', 'status_only', FALSE);

-- 接続先 API の利用記録（電話番号・接続キーは記録しない）
CREATE TABLE lab_api_access_logs (
    log_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_id TEXT,
    endpoint TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_misconfigured', 'denied_not_found', 'denied_invalid_request', 'blocked_rate_limit')),
    http_status INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599)
);

CREATE INDEX lab_api_access_logs_client_time ON lab_api_access_logs (client_id, occurred_at);
CREATE INDEX lab_api_access_logs_unauth_time ON lab_api_access_logs (occurred_at) WHERE client_id IS NULL;

-- 不審な利用の検知記録
CREATE TABLE lab_api_alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_id TEXT NOT NULL,
    alert_kind TEXT NOT NULL,
    observed_count INTEGER NOT NULL CHECK (observed_count > 0),
    window_seconds INTEGER NOT NULL CHECK (window_seconds > 0)
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- 会員台帳は4列だけ（氏名・メール・住所は読めない）。電話番号は社内向けの書き出し口のために読める
GRANT SELECT (member_code, service_code, status, phone_number) ON lab_members TO lab_app;
GRANT SELECT (client_id, api_key_sha256, service_scope, response_profile, is_active) ON lab_api_connections TO lab_app;
-- 記録は追記と（偏りの集計のための）読み取りだけ。更新・削除はできない
GRANT SELECT, INSERT ON lab_api_access_logs TO lab_app;
GRANT SELECT, INSERT ON lab_api_alerts TO lab_app;
GRANT USAGE ON SEQUENCE lab_api_access_logs_log_id_seq TO lab_app;
GRANT USAGE ON SEQUENCE lab_api_alerts_alert_id_seq TO lab_app;
