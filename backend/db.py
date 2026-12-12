# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

_MIGRATE_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS bucket_book(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bucket_code TEXT NOT NULL,
  region_code TEXT NOT NULL,
  quota_gb REAL NOT NULL,
  storage_class TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS shard_session(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_no TEXT NOT NULL,
  bucket_code TEXT NOT NULL,
  object_key TEXT NOT NULL,
  part_size REAL NOT NULL,
  declared_parts REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS shard_part(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  part_no TEXT NOT NULL,
  session_no TEXT NOT NULL,
  byte_len REAL NOT NULL,
  body_md5 TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS etag_chain(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chain_no TEXT NOT NULL,
  session_no TEXT NOT NULL,
  part_count REAL NOT NULL,
  composite_etag TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS merge_complete(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merge_no TEXT NOT NULL,
  chain_no TEXT NOT NULL,
  object_etag TEXT NOT NULL,
  merged_bytes REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS lifecycle_policy(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_no TEXT NOT NULL,
  bucket_code TEXT NOT NULL,
  abort_days REAL NOT NULL,
  expire_days REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS outbound_sign(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sign_no TEXT NOT NULL,
  merge_no TEXT NOT NULL,
  signer TEXT NOT NULL,
  ticket TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT,
  ticket_state TEXT NOT NULL DEFAULT '未签发',
  valid_from TEXT,
  expires_at TEXT,
  voided_at TEXT,
  void_reason TEXT
);
CREATE TABLE IF NOT EXISTS rollback_record(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rollback_no TEXT NOT NULL,
  ticket TEXT,
  sign_id INTEGER,
  sign_no TEXT,
  object_key TEXT,
  session_no TEXT,
  part_ref TEXT,
  source TEXT NOT NULL,
  outcome TEXT NOT NULL,
  ticket_valid INTEGER NOT NULL DEFAULT 0,
  strategy TEXT,
  reason TEXT,
  actor TEXT,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS trial_shard_record(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  trial_no TEXT NOT NULL,
  session_no TEXT NOT NULL,
  object_key TEXT,
  part_number TEXT,
  hex TEXT,
  byte_len REAL,
  body_md5 TEXT,
  record_kind TEXT NOT NULL DEFAULT 'shadow_trial',
  is_current INTEGER NOT NULL DEFAULT 0,
  status TEXT,
  actor TEXT,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS rollback_config(
  config_key TEXT PRIMARY KEY,
  config_value TEXT NOT NULL,
  updated_by TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  table_name TEXT,
  row_id INTEGER,
  action TEXT,
  detail TEXT,
  actor TEXT,
  created_at TEXT
);
"""


def data_dir() -> Path:
    return Path(os.environ.get("OBJSHARD_DATA") or "/data")


def db_path() -> Path:
    folder = data_dir()
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "objshard.sqlite3"


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    # timeout 是 sqlite3 驱动层的锁等待；busy_timeout 再显式兜底，
    # 保证并发压测下写冲突由 SQLite 重试而不是立刻抛 database is locked。
    conn = sqlite3.connect(db_path(), timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=15000")
        # WAL + NORMAL：实验室库（含慢 fsync 的挂载盘）下显著缩短写事务持锁窗口，
        # 逻辑语义不变；journal_mode 为库级持久属性，在 ensure_db 中切换为 WAL。
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    return conn


def ensure_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        try:
            # 持久切换到 WAL：允许并发读 + 单写，写事务持锁窗口最短化。
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if mode is not None and str(mode[0]).lower() != "wal":
                conn.execute("PRAGMA journal_mode=DELETE")
        except sqlite3.Error:
            pass
        conn.commit()


# 旧库升级：outbound_sign 在 objshard-13 增加票据有效期/作废列。
_OUTBOUND_COLUMNS = (
    ("ticket_state", "TEXT NOT NULL DEFAULT '未签发'"),
    ("valid_from", "TEXT"),
    ("expires_at", "TEXT"),
    ("voided_at", "TEXT"),
    ("void_reason", "TEXT"),
)


def migrate() -> None:
    with _MIGRATE_LOCK:
        ensure_db()
        with connect() as conn:
            existing = {row["name"] for row in conn.execute("PRAGMA table_info(outbound_sign)").fetchall()}
            for name, decl in _OUTBOUND_COLUMNS:
                if name not in existing:
                    try:
                        conn.execute(f"ALTER TABLE outbound_sign ADD COLUMN {name} {decl}")
                        conn.commit()
                    except sqlite3.OperationalError as exc:
                        # 并发迁移时可能已由另一连接加列。
                        if "duplicate column name" not in str(exc).lower():
                            raise


def audit(table: str, row_id: int, action: str, detail: str, actor: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
            (table, row_id, action, detail, actor, now_iso()),
        )
        conn.commit()
