-- 校园网自连 SQLite 结构
-- 位置由 project/backend/campusnet/paths.py 计算，默认 database/campusnet.db

PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS accounts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL,
    portal_url        TEXT    NOT NULL,
    probe_url         TEXT    NOT NULL DEFAULT 'http://www.msftconnecttest.com/connecttest.txt',
    username          TEXT    NOT NULL,
    password_obf      TEXT    NOT NULL,
    username_field    TEXT    NOT NULL DEFAULT '',
    password_field    TEXT    NOT NULL DEFAULT '',
    password_mode     TEXT    NOT NULL DEFAULT 'plain',
    login_mode        TEXT    NOT NULL DEFAULT 'http',
    interface         TEXT    NOT NULL DEFAULT '',
    extra_fields      TEXT    NOT NULL DEFAULT '{}',
    submit_button     TEXT    NOT NULL DEFAULT '',
    max_retries       INTEGER NOT NULL DEFAULT 3,
    enabled           INTEGER NOT NULL DEFAULT 1,
    last_state        TEXT    NOT NULL DEFAULT 'unknown',
    last_checked_at   TEXT,
    last_ok_at        TEXT,
    created_at        TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    updated_at        TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    account_id  INTEGER,
    level       TEXT    NOT NULL DEFAULT 'info',
    stage       TEXT    NOT NULL DEFAULT '',
    state       TEXT    NOT NULL DEFAULT '',
    message     TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wake_plans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    mac         TEXT    NOT NULL,
    broadcast   TEXT    NOT NULL DEFAULT '255.255.255.255',
    port        INTEGER NOT NULL DEFAULT 9,
    schedule    TEXT    NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    mac         TEXT    NOT NULL,
    note        TEXT,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS pair_codes (
    code_hash   TEXT    PRIMARY KEY,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    expires_at  TEXT    NOT NULL,
    used_at     TEXT,
    failures    INTEGER NOT NULL DEFAULT 0,
    user_agent  TEXT
);

CREATE TABLE IF NOT EXISTS quality_samples (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    score       INTEGER NOT NULL,
    grade       TEXT    NOT NULL,
    latency_ms  REAL,
    jitter_ms   REAL,
    loss_pct    REAL,
    dns_ms      REAL,
    portal_ms   REAL,
    canary_ms   REAL,
    online      INTEGER,
    detail      TEXT    NOT NULL DEFAULT ''
);


CREATE TABLE IF NOT EXISTS login_attempts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id  INTEGER NOT NULL,
    ts          TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);


CREATE TABLE IF NOT EXISTS portal_sessions (
    session_key TEXT PRIMARY KEY,
    cookies     TEXT NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);


CREATE TABLE IF NOT EXISTS speed_tests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    kind        TEXT    NOT NULL DEFAULT 'download',
    mbps        REAL,
    streams     INTEGER,
    seconds     REAL,
    bytes       INTEGER,
    url         TEXT    NOT NULL DEFAULT '',
    bloat_ms    REAL,
    grade       TEXT    NOT NULL DEFAULT ''
);


CREATE TABLE IF NOT EXISTS usage_samples (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id     INTEGER NOT NULL,
    ts             TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    online         INTEGER NOT NULL DEFAULT 0,
    sum_bytes      INTEGER,
    sum_seconds    INTEGER,
    user_balance   INTEGER,
    wallet_balance INTEGER,
    devices        INTEGER
);

CREATE INDEX IF NOT EXISTS idx_events_ts     ON events (ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_acc    ON events (account_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_accounts_name ON accounts (name);
CREATE INDEX IF NOT EXISTS idx_quality_ts    ON quality_samples (ts DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_account_ts ON login_attempts (account_id, ts);
CREATE INDEX IF NOT EXISTS idx_portal_sessions_updated ON portal_sessions (updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_speed_tests_ts ON speed_tests (ts DESC);
CREATE INDEX IF NOT EXISTS idx_usage_samples_account_id ON usage_samples (account_id, id DESC);
