# -*- coding: utf-8 -*-
"""出站票据门闩（objshard-13）。

铁律：只要出站票尚未正式作废/注销且仍在有效期内，任何朝“试分片”方向的
逆向回退都必须全盘拦下——出站签发详情、分片落盘队列、分片会话卡片三个切面
共用本模块的同一套判定，禁止各页各自推演、禁止有效票标记与试分片标记并写。

账实三边：
  票据主行 outbound_sign
    -> 合并边 merge_complete(merge_no)
    -> 链边 etag_chain(chain_no)
    -> 会话边 shard_session(session_no, object_key)
    -> 落盘边 shard_part(session_no)

并发：进程内按票据/对象键的互斥锁 + SQLite ``BEGIN IMMEDIATE`` 即时事务
双重互斥，两路并发抢同一张有效票时只会看到“拦截”，试分片主行不会互相覆盖。

策略热修：rollback_config 中的回退策略可运行时切换，但票据硬门闩不随策略
放松——任何策略下有效票回退一律零成功。
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
import uuid
from datetime import datetime
from typing import Any

from db import db_path, migrate, now_iso
from services.policy import (
    TICKET_EXPIRED_STATUSES,
    TICKET_VALID_STATUSES,
    TICKET_VOID_STATUSES,
    TRIAL_STATUS,
)

# ---------------------------------------------------------------------------
# 策略注册表：热修可切换；ticket_guard 恒为 hard，不可被策略关闭。
# ---------------------------------------------------------------------------
STRATEGIES: dict[str, dict[str, str]] = {
    "ticket_locked": {
        "label": "票据硬门闩（默认）",
        "ticket_guard": "hard",
        "rollback_shape": "reset_edges",
        "desc": "有效票一律拦截；票作废注销后，会话边与落盘边一致退回试分片。",
    },
    "shadow": {
        "label": "影子试写策略",
        "ticket_guard": "hard",
        "rollback_shape": "shadow_snapshot",
        "desc": "有效票同样硬拦；放行回退时先把正式边快照进影子台账，再退试分片。",
    },
    "legacy_reset": {
        "label": "旧版重置策略（热修对照）",
        "ticket_guard": "hard",
        "rollback_shape": "reset_edges",
        "desc": "保留旧版重置外形，但票据门闩依旧优先，有效票零放行。",
    },
}
DEFAULT_STRATEGY = "ticket_locked"
CONFIG_KEY = "rollback_strategy"

NOTICE_ACTIVE = "出站票仍在有效期内，已正式定档出站的对象禁止退回试分片；请先在出站签发详情正式作废注销票据。"
NOTICE_LOCKED_ENTRY = "十六进制字节流试写入口已关严：有效出站票存续期内不得重跑试写，测试块不得叠到正式对象键。"
NOTICE_OPEN = "出站票已失效（作废/注销或到期），允许退回试分片并重开字节流试写；影子试写记录不冒充现行分片。"


class GuardError(ValueError):
    """门闩业务错误。http_status 由 HTTP 层映射。"""

    code = "GUARD_REJECTED"
    http_status = 400

    def __init__(self, message: str, *, code: str | None = None, http_status: int | None = None, state: dict[str, Any] | None = None):
        super().__init__(message)
        if code:
            self.code = code
        if http_status:
            self.http_status = http_status
        self.state = state


class TicketActiveError(GuardError):
    """有效票下的试分片回退/试写：必须 409 且不落任何成功记录。"""

    code = "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"
    http_status = 409


# ---------------------------------------------------------------------------
# 进程内互斥锁（按票据/对象键分桶）
# ---------------------------------------------------------------------------
_LOCKS_REGISTRY = threading.Lock()
_KEY_LOCKS: dict[str, threading.Lock] = {}

# 进程内所有门闩写事务（回退/签发/作废/策略热修/影子试写）的全局串行锁。
# 与按票键锁叠加：键锁保证同一对象的业务互斥，写锁保证 SQLite 写事务绝不
# 在本进程内重叠；跨进程（如独立压测脚本/服务）由 busy_timeout + 重试兜底。
_WRITE_LOCK = threading.Lock()


def key_lock(key: str) -> threading.Lock:
    with _LOCKS_REGISTRY:
        lock = _KEY_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _KEY_LOCKS[key] = lock
        return lock


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path()), isolation_level=None, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _begin_immediate(conn: sqlite3.Connection, *, attempts: int = 20) -> None:
    """BEGIN IMMEDIATE 加锁重试：极端跨进程争用下也不把 database is locked 漏给调用方。"""
    delay = 0.01
    last_exc: sqlite3.OperationalError | None = None
    for _ in range(attempts):
        try:
            conn.execute("BEGIN IMMEDIATE")
            return
        except sqlite3.OperationalError as exc:  # 锁冲突：退避后重试
            last_exc = exc
            text = str(exc).lower()
            if "locked" not in text and "busy" not in text:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 0.2)
    assert last_exc is not None
    raise last_exc


_SCHEMA_LOCK = threading.Lock()
_SCHEMA_READY: set[str] = set()


def _ensure_schema() -> None:
    """每个数据库文件只跑一次幂等迁移，避免压测并发重复 DDL。"""
    path = str(db_path())
    with _SCHEMA_LOCK:
        if path in _SCHEMA_READY:
            return
        migrate()
        _SCHEMA_READY.add(path)


def _dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def _gen_no(prefix: str) -> str:
    return prefix + "-" + datetime.now().strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:8]


def _parse_ts(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    text = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.astimezone()
            return dt
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.astimezone()
        return dt
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# 身份解析：ref 可以是票号 / 签发号 / 签发行 id / 会话号 / 对象键 / 落盘行 id /
# 合并号 / 链号，统一解析到“票据主行 + 三边”。
# ---------------------------------------------------------------------------
def resolve_on(conn: sqlite3.Connection, ref: Any = None, **kw: Any) -> dict[str, Any]:
    ref_text = "" if ref is None else str(ref).strip()
    sign: dict[str, Any] | None = None
    sign_id = kw.get("sign_id")
    ticket = kw.get("ticket")
    sign_no = kw.get("sign_no")
    session_no = kw.get("session_no")
    object_key = kw.get("object_key")
    part_id = kw.get("part_id")

    def first_row(sql: str, args: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        return _dict(conn.execute(sql, args).fetchone())

    # 1) 显式签发行 id
    if sign_id not in (None, ""):
        sign = first_row("SELECT * FROM outbound_sign WHERE id=?", (int(sign_id),))
    # 2) 显式票号 / 签发号
    if sign is None and ticket not in (None, ""):
        sign = first_row("SELECT * FROM outbound_sign WHERE ticket=? ORDER BY id DESC LIMIT 1", (str(ticket),))
    if sign is None and sign_no not in (None, ""):
        sign = first_row("SELECT * FROM outbound_sign WHERE sign_no=? ORDER BY id DESC LIMIT 1", (str(sign_no),))
    # 3) 用自由引用匹配票据主行
    if sign is None and ref_text:
        if ref_text.isdigit():
            sign = first_row("SELECT * FROM outbound_sign WHERE id=?", (int(ref_text),))
        if sign is None:
            sign = first_row(
                "SELECT * FROM outbound_sign WHERE ticket=? OR sign_no=? ORDER BY id DESC LIMIT 1",
                (ref_text, ref_text),
            )
    # 4) 自由引用匹配会话边（会话号 / 对象键）
    session: dict[str, Any] | None = None
    if session_no not in (None, ""):
        session = first_row("SELECT * FROM shard_session WHERE session_no=? ORDER BY id DESC LIMIT 1", (str(session_no),))
    if session is None and object_key not in (None, ""):
        session = first_row("SELECT * FROM shard_session WHERE object_key=? ORDER BY id DESC LIMIT 1", (str(object_key),))
    if session is None and ref_text:
        session = first_row("SELECT * FROM shard_session WHERE session_no=? ORDER BY id DESC LIMIT 1", (ref_text,))
        if session is None:
            session = first_row("SELECT * FROM shard_session WHERE object_key=? ORDER BY id DESC LIMIT 1", (ref_text,))
    # 5) 自由引用匹配落盘边 id / 落盘行
    part_row: dict[str, Any] | None = None
    if part_id not in (None, ""):
        part_row = first_row("SELECT * FROM shard_part WHERE id=?", (int(part_id),))
    if part_row is None and ref_text.isdigit():
        part_row = first_row("SELECT * FROM shard_part WHERE id=?", (int(ref_text),))
    if part_row is not None and session is None:
        session = first_row("SELECT * FROM shard_session WHERE session_no=? ORDER BY id DESC LIMIT 1", (part_row["session_no"],))
    # 6) 自由引用匹配合并号 / 链号
    merge: dict[str, Any] | None = None
    chain: dict[str, Any] | None = None
    if ref_text:
        merge = first_row("SELECT * FROM merge_complete WHERE merge_no=? ORDER BY id DESC LIMIT 1", (ref_text,))
        if merge is None:
            chain = first_row("SELECT * FROM etag_chain WHERE chain_no=? ORDER BY id DESC LIMIT 1", (ref_text,))
    # 正向：票据 -> 合并 -> 链 -> 会话
    if sign is not None:
        if merge is None and sign.get("merge_no"):
            merge = first_row("SELECT * FROM merge_complete WHERE merge_no=? ORDER BY id DESC LIMIT 1", (sign["merge_no"],))
        if merge is not None and chain is None and merge.get("chain_no"):
            chain = first_row("SELECT * FROM etag_chain WHERE chain_no=? ORDER BY id DESC LIMIT 1", (merge["chain_no"],))
        if chain is not None and session is None and chain.get("session_no"):
            session = first_row("SELECT * FROM shard_session WHERE session_no=? ORDER BY id DESC LIMIT 1", (chain["session_no"],))
    # 反向：会话 -> 链 -> 合并 -> 票据
    if session is not None:
        if chain is None:
            chain = first_row("SELECT * FROM etag_chain WHERE session_no=? ORDER BY id DESC LIMIT 1", (session["session_no"],))
        if chain is not None and merge is None and chain.get("chain_no"):
            merge = first_row("SELECT * FROM merge_complete WHERE chain_no=? ORDER BY id DESC LIMIT 1", (chain["chain_no"],))
        if merge is not None and sign is None and merge.get("merge_no"):
            sign = first_row("SELECT * FROM outbound_sign WHERE merge_no=? ORDER BY id DESC LIMIT 1", (merge["merge_no"],))
    if chain is None and merge is not None and merge.get("chain_no"):
        chain = first_row("SELECT * FROM etag_chain WHERE chain_no=? ORDER BY id DESC LIMIT 1", (merge["chain_no"],))

    parts: list[dict[str, Any]] = []
    if session is not None:
        parts = [
            _dict(r)
            for r in conn.execute(
                "SELECT * FROM shard_part WHERE session_no=? ORDER BY CAST(part_no AS INTEGER), id",
                (session["session_no"],),
            ).fetchall()
        ]
    elif part_row is not None:
        parts = [part_row]

    return {
        "ref": ref_text,
        "sign": sign,
        "merge": merge,
        "chain": chain,
        "session": session,
        "parts": parts,
        "part_row": part_row,
    }


def resolve(ref: Any = None, **kw: Any) -> dict[str, Any]:
    _ensure_schema()
    conn = _connect()
    try:
        return resolve_on(conn, ref, **kw)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 票据有效性（唯一判定口径）
# ---------------------------------------------------------------------------
def ticket_evaluation(sign: dict[str, Any] | None, now: datetime | None = None) -> tuple[bool, str, str]:
    """返回 (是否有效, 票态标签, 说明)。"""
    if not sign:
        return False, "无出站票", "该对象没有出站票据主行"
    state = str(sign.get("ticket_state") or "").strip()
    status = str(sign.get("status") or "").strip()
    if state in TICKET_VOID_STATUSES or status in TICKET_VOID_STATUSES:
        return False, "已作废", "出站票已正式作废注销：" + str(sign.get("void_reason") or "票据注销")
    if status in TICKET_EXPIRED_STATUSES or state == "已过期":
        return False, "已过期", "出站票状态为已过期"
    expires = _parse_ts(sign.get("expires_at"))
    if expires is not None:
        moment = now or datetime.now().astimezone()
        if moment >= expires:
            return False, "已过期", "出站票有效期止于 " + str(sign.get("expires_at"))
    if status in TICKET_VALID_STATUSES or state == "有效":
        window = "长期有效" if not sign.get("expires_at") else "有效期至 " + str(sign.get("expires_at"))
        return True, "有效", "出站票 " + str(sign.get("ticket") or "") + " 在有效期内（" + window + "）"
    return False, "未签发", "出站票尚未正式签发（主行状态=" + (status or "空") + "）"


def _strategy_value_on(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT config_value FROM rollback_config WHERE config_key=?", (CONFIG_KEY,)).fetchone()
    return str(row["config_value"]) if row else DEFAULT_STRATEGY


def get_strategy() -> dict[str, Any]:
    _ensure_schema()
    conn = _connect()
    try:
        current = _strategy_value_on(conn)
    finally:
        conn.close()
    return {"current": current, "strategies": STRATEGIES, "hot_switchable": True, "ticket_guard": "hard"}


def set_strategy(mode: str, actor: str = "system") -> dict[str, Any]:
    mode = str(mode or "").strip()
    if not mode:
        raise GuardError("回退策略不能为空")
    if mode not in STRATEGIES:
        raise GuardError(f"未知回退策略：{mode}（可选 {sorted(STRATEGIES)}）")
    _ensure_schema()
    with _WRITE_LOCK:
        conn = _connect()
        try:
            _begin_immediate(conn)
            conn.execute(
                "INSERT INTO rollback_config(config_key, config_value, updated_by, updated_at) VALUES (?,?,?,?) "
                "ON CONFLICT(config_key) DO UPDATE SET config_value=excluded.config_value, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                (CONFIG_KEY, mode, actor or "system", now_iso()),
            )
            conn.execute(
                "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
                ("rollback_config", 0, "strategy_switch", "状态回退策略热修切换 -> " + mode + "（票据硬门闩不变）", actor or "system", now_iso()),
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()
    return get_strategy()


# ---------------------------------------------------------------------------
# 规范页态：三个页面、对账、卡片入口全部读这里
# ---------------------------------------------------------------------------
def build_state(obj: dict[str, Any], conn: sqlite3.Connection | None = None) -> dict[str, Any]:
    sign = obj.get("sign")
    session = obj.get("session")
    parts = obj.get("parts") or []
    effective, ticket_label, ticket_reason = ticket_evaluation(sign)
    session_status = str((session or {}).get("status") or "").strip()
    session_trial = session_status == TRIAL_STATUS

    ticket_code = str((sign or {}).get("ticket") or "")
    session_no = str((session or {}).get("session_no") or (obj.get("part_row") or {}).get("session_no") or "")
    object_key = str((session or {}).get("object_key") or "")
    sign_id = int(sign["id"]) if sign and sign.get("id") is not None else None

    violations: list[dict[str, str]] = []
    sign_status = str((sign or {}).get("status") or "").strip()
    sign_trial = sign_status == TRIAL_STATUS
    # 1) 有效票标记与试分片标记并写（同键双现行）：会话边或票据主行任一挂试分片都算。
    if effective and (session_trial or sign_trial):
        where = []
        if session_trial:
            where.append("会话 " + session_no)
        if sign_trial:
            where.append("票据主行 " + ticket_code)
        violations.append(
            {"code": "VALID_TICKET_WITH_TRIAL_MARKER", "level": "critical",
             "text": "有效出站票与试分片标记并写：" + "；".join(where) + " 同时挂着有效票 " + ticket_code + " 和试分片状态"}
        )
    # 2) 台账里存在“有效票下回退成功”的非法记录（旧缺陷/绕过写入）
    illegal_rollbacks: list[dict[str, Any]] = []
    if conn is not None:
        q = (
            "SELECT * FROM rollback_record WHERE outcome='rolled_back' AND ticket_valid=1"
            + (" AND (ticket=? OR session_no=? OR object_key=? OR sign_id=?)" if any([ticket_code, session_no, object_key, sign_id]) else "")
        )
        args: tuple[Any, ...] = ()
        if any([ticket_code, session_no, object_key, sign_id]):
            args = (ticket_code, session_no, object_key, sign_id)
        for row in conn.execute(q, args).fetchall():
            rec = _dict(row)
            illegal_rollbacks.append(rec)
            violations.append(
                {"code": "ILLEGAL_ROLLBACK_UNDER_VALID_TICKET", "level": "critical",
                 "text": "回退台账 " + str(rec.get("rollback_no")) + " 在有效票存续期写入了成功回退记录"}
            )
        # 3) 影子试写记录冒充现行分片
        shadow_current = conn.execute(
            "SELECT COUNT(*) AS c FROM trial_shard_record WHERE is_current=1"
            + (" AND session_no=?" if session_no else ""),
            ((session_no,) if session_no else ()),
        ).fetchone()["c"]
        if shadow_current:
            violations.append(
                {"code": "SHADOW_TRIAL_AS_CURRENT", "level": "critical",
                 "text": f"有 {shadow_current} 条影子试分片记录被标成现行分片，不得冒充正式分片"}
            )

    # 唯一口径：试写入口是否放开，只认票据是否失效，绝不认会话当前状态。
    rollback_allowed = not effective
    trial_writable = not effective
    if effective:
        marker = "已出站·票据有效"
        entry_mode = "locked"
        notice = NOTICE_ACTIVE
    elif session_trial:
        marker = "试分片·可重写"
        entry_mode = "open"
        notice = NOTICE_OPEN
    else:
        marker = session_status or "在册分片"
        entry_mode = "open" if not sign else "locked"
        # 无票（尚未出站）对象本来就在分片环节；有票但未签发/已失效则放开。
        if sign and ticket_label in ("未签发",):
            entry_mode = "open"
            notice = "票据尚未正式签发，对象仍在分片环节，可试写。"
        elif not sign:
            notice = "对象尚无出站票据，处于分片环节，可正常试写与回退。"
        else:
            notice = NOTICE_OPEN

    part_statuses: dict[str, int] = {}
    for part in parts:
        label = str(part.get("status") or "未知")
        part_statuses[label] = part_statuses.get(label, 0) + 1

    return {
        "ref": obj.get("ref") or "",
        "identity": {
            "sign_id": sign_id,
            "sign_no": (sign or {}).get("sign_no"),
            "ticket": ticket_code or None,
            "ticket_state": ticket_label,
            "ticket_reason": ticket_reason,
            "expires_at": (sign or {}).get("expires_at"),
            "voided_at": (sign or {}).get("voided_at"),
            "session_no": session_no or None,
            "object_key": object_key or None,
            "bucket_code": (session or {}).get("bucket_code"),
            "merge_no": (obj.get("merge") or {}).get("merge_no") or (sign or {}).get("merge_no"),
            "chain_no": (obj.get("chain") or {}).get("chain_no"),
            "session_status": session_status or None,
            "part_count": len(parts),
            "part_statuses": part_statuses,
        },
        "ticket_valid": effective,
        "outbound_locked": effective,
        "rollback_allowed": rollback_allowed,
        "trial_writable": trial_writable,
        "entry_mode": entry_mode,
        "marker": marker,
        "notice": notice,
        "violations": violations,
        "illegal_rollbacks": illegal_rollbacks,
        "aligned": not violations,
        "surfaces": {
            "releases": {"label": "出站签发详情", "reject_rollback": effective, "show_notice": True, "trial_entry": "absent"},
            "parts": {"label": "分片落盘队列", "reject_rollback": effective, "show_notice": True, "rollback_button": "disabled" if effective else "enabled"},
            "sessions": {"label": "分片会话卡片", "reject_rollback": effective, "show_notice": True, "trial_entry": "closed" if effective else "open"},
        },
    }


def state_for_ref(ref: Any = None, **kw: Any) -> dict[str, Any]:
    _ensure_schema()
    conn = _connect()
    try:
        obj = resolve_on(conn, ref, **kw)
        return build_state(obj, conn)
    finally:
        conn.close()


def all_states(limit: int = 200) -> list[dict[str, Any]]:
    """以票据主行为主干，补齐没有票据的会话对象，保证同键只有一种页态。"""
    _ensure_schema()
    conn = _connect()
    try:
        states: list[dict[str, Any]] = []
        seen_sessions: set[str] = set()
        for sign in conn.execute("SELECT * FROM outbound_sign ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
            obj = resolve_on(conn, None, sign_id=sign["id"])
            st = build_state(obj, conn)
            states.append(st)
            sno = st["identity"]["session_no"]
            if sno:
                seen_sessions.add(sno)
        for session in conn.execute("SELECT * FROM shard_session ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
            if session["session_no"] in seen_sessions:
                continue
            obj = resolve_on(conn, None, session_no=session["session_no"])
            states.append(build_state(obj, conn))
        return states
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 回退台账 / 影子试写台账
# ---------------------------------------------------------------------------
def _insert_record(
    conn: sqlite3.Connection,
    *,
    source: str,
    outcome: str,
    ticket_valid: bool,
    strategy: str,
    reason: str,
    actor: str,
    obj: dict[str, Any],
    rollback_no: str | None = None,
    part_ref: str | None = None,
) -> str:
    ident = build_state(obj, conn)["identity"]
    no = rollback_no or _gen_no("RB")
    conn.execute(
        "INSERT INTO rollback_record(rollback_no, ticket, sign_id, sign_no, object_key, session_no, part_ref, "
        "source, outcome, ticket_valid, strategy, reason, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            no, ident["ticket"], ident["sign_id"], ident["sign_no"], ident["object_key"], ident["session_no"],
            part_ref, source or "api", outcome, 1 if ticket_valid else 0, strategy, reason or "", actor or "system", now_iso(),
        ),
    )
    return no


def _audit(conn: sqlite3.Connection, table: str, row_id: int, action: str, detail: str, actor: str) -> None:
    conn.execute(
        "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
        (table, row_id or 0, action, detail, actor or "system", now_iso()),
    )


def _lock_key_for(obj: dict[str, Any], explicit_ticket: str | None = None) -> str:
    sign = obj.get("sign") or {}
    ident_session = obj.get("session") or {}
    ticket = explicit_ticket or str(sign.get("ticket") or "")
    if ticket:
        return "ticket:" + ticket
    if sign.get("id") is not None:
        return "sign:" + str(sign["id"])
    if ident_session.get("object_key"):
        return "object:" + str(ident_session["object_key"])
    if ident_session.get("session_no"):
        return "session:" + str(ident_session["session_no"])
    return "ref:" + str(obj.get("ref") or "unknown")


def assert_rollback_allowed(*, session_no: str | None = None, object_key: str | None = None, ref: Any = None,
                            ticket: str | None = None, source: str = "status") -> dict[str, Any]:
    """供既有 /status 写口与建单口复用的硬校验；不产生回退台账。"""
    st = state_for_ref(ref, session_no=session_no, object_key=object_key, ticket=ticket)
    if st["ticket_valid"]:
        raise TicketActiveError(
            f"出站票 {st['identity'].get('ticket')} 仍在有效期内，禁止把 {st['identity'].get('object_key') or st['identity'].get('session_no')} 退回试分片（{source} 口已拦截）",
            state=st,
        )
    return st


def back_to_trial(ref: Any = None, *, ticket: str | None = None, sign_id: int | None = None,
                  session_no: str | None = None, object_key: str | None = None,
                  source: str = "api", actor: str = "system", reason: str = "",
                  strategy: str | None = None) -> dict[str, Any]:
    """把对象逆向退回试分片。有效票下必定抛出 TicketActiveError，且无成功记录。"""
    _ensure_schema()
    pre = resolve(ref, ticket=ticket, sign_id=sign_id, session_no=session_no, object_key=object_key)
    if not pre.get("session") and not pre.get("parts") and not pre.get("sign"):
        raise GuardError("找不到要退回试分片的对象（票据/会话/对象键均未命中）")
    key = _lock_key_for(pre, ticket)
    lock = key_lock(key)
    # 锁序固定：先按票/键的业务锁，再取进程级写锁，避免与策略热修等写事务交叉。
    with lock, _WRITE_LOCK:
        conn = _connect()
        committed = False
        try:
            _begin_immediate(conn)
            obj = resolve_on(conn, ref, ticket=ticket, sign_id=sign_id, session_no=session_no, object_key=object_key)
            if not obj.get("session") and not obj.get("parts") and not obj.get("sign"):
                raise GuardError("找不到要退回试分片的对象（票据/会话/对象键均未命中）")
            strategy_now = strategy or _strategy_value_on(conn)
            effective, label, why = ticket_evaluation(obj.get("sign"))
            if effective:
                # 拦截：只写“已拦截”台账与审计，绝不改会话边/落盘边，绝不写成功记录。
                _insert_record(
                    conn, source=source, outcome="blocked", ticket_valid=True, strategy=strategy_now,
                    reason="有效票拦截回退：" + why + ("；操作说明：" + reason if reason else ""),
                    actor=actor, obj=obj,
                )
                sign = obj.get("sign") or {}
                _audit(conn, "outbound_sign", int(sign.get("id") or 0), "rollback_blocked",
                       f"有效票 {sign.get('ticket')} 拦截 {source} 回退试分片：{why}", actor)
                conn.commit()
                committed = True
                state = build_state(obj, conn)
                raise TicketActiveError(
                    "已出站对象禁止退回试分片：" + why + "。请先在出站签发详情作废注销票据。",
                    state=state,
                )

            # 放行路径（票已作废/注销/到期或本就无有效票）：跨表一致退回。
            now = now_iso()
            session = obj.get("session")
            shape = STRATEGIES.get(strategy_now, STRATEGIES[DEFAULT_STRATEGY]).get("rollback_shape", "reset_edges")
            if session is not None:
                old_note = str(session.get("note") or "")
                add = f"[{now}] {source} 退回试分片（策略 {strategy_now}，操作人 {actor}）" + (f"；原因：{reason}" if reason else "")
                note = (old_note + " | " + add) if old_note else add
                conn.execute(
                    "UPDATE shard_session SET status=?, note=?, updated_at=? WHERE id=?",
                    (TRIAL_STATUS, note, now, session["id"]),
                )
            session_no_value = (session or {}).get("session_no") or (obj.get("part_row") or {}).get("session_no") or ""
            if session_no_value:
                # 影子快照：把退回前的正式落盘边摘要存入影子台账，is_current 恒 0。
                for part in obj.get("parts") or []:
                    conn.execute(
                        "INSERT INTO trial_shard_record(trial_no, session_no, object_key, part_number, hex, byte_len, body_md5, "
                        "record_kind, is_current, status, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (_gen_no("SNP"), session_no_value, (session or {}).get("object_key"), str(part.get("part_no") or ""),
                         "", float(part.get("byte_len") or 0), str(part.get("body_md5") or ""),
                         "formal_edge_snapshot", 0, "已快照", actor or "system", now),
                    )
                # 无论热修到哪种策略外形，放行后的规范页态都必须是会话边+落盘边一致
                # 回到试分片（shadow 策略额外保留快照，绝不只快照不回退）。
                conn.execute(
                    "UPDATE shard_part SET status=?, note=?, updated_at=? WHERE session_no=?",
                    (TRIAL_STATUS, f"[{now}] 随会话退回试分片重写（{source}/{actor}/策略 {strategy_now}）", now, session_no_value),
                )
            rb_no = _insert_record(
                conn, source=source, outcome="rolled_back", ticket_valid=False, strategy=strategy_now,
                reason=reason or ("票据已失效，按策略 " + strategy_now + " 退回试分片"), actor=actor, obj=obj,
            )
            sign = obj.get("sign") or {}
            _audit(conn, "shard_session", int((session or {}).get("id") or 0), "rollback_to_trial",
                   f"回退记录 {rb_no}：{source} 将 {session_no_value} 退回试分片（策略 {strategy_now}）", actor)
            conn.commit()
            committed = True
            obj2 = resolve_on(conn, ref, ticket=ticket, sign_id=sign_id, session_no=session_no, object_key=object_key)
            state = build_state(obj2, conn)
            return {"ok": True, "rollback_no": rb_no, "strategy": strategy_now, "shape": shape, "state": state}
        except TicketActiveError:
            raise
        except GuardError:
            raise
        except Exception as exc:  # 事务异常必须回滚，杜绝半写
            if not committed:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise GuardError("回退试分片失败：" + str(exc)) from exc
        finally:
            if not committed:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            conn.close()


# ---------------------------------------------------------------------------
# 票据正式签发 / 作废注销（唯一能改变门闩的正规动作）
# ---------------------------------------------------------------------------
def issue_ticket(ref: Any = None, *, ticket: str | None = None, sign_id: int | None = None,
                 actor: str = "system", ttl_seconds: int | None = None, valid_days: float | None = None,
                 expires_at: str | None = None) -> dict[str, Any]:
    _ensure_schema()
    pre = resolve(ref, ticket=ticket, sign_id=sign_id)
    sign = pre.get("sign")
    if not sign:
        raise GuardError("找不到出站签发主行，无法签发票据")
    key = _lock_key_for(pre)
    with key_lock(key), _WRITE_LOCK:
        conn = _connect()
        committed = False
        try:
            _begin_immediate(conn)
            row = conn.execute("SELECT * FROM outbound_sign WHERE id=?", (sign["id"],)).fetchone()
            if row is None:
                raise GuardError("出站签发主行不存在")
            now = now_iso()
            expire_value = expires_at
            if not expire_value:
                ttl = ttl_seconds
                if valid_days is not None:
                    ttl = int(float(valid_days) * 86400)
                if ttl is not None:
                    from datetime import timedelta
                    expire_value = (datetime.now().astimezone() + timedelta(seconds=int(ttl))).isoformat(timespec="seconds")
            conn.execute(
                "UPDATE outbound_sign SET status='已签发', ticket_state='有效', valid_from=COALESCE(valid_from,?), "
                "expires_at=?, voided_at=NULL, void_reason=NULL, updated_at=? WHERE id=?",
                (now, expire_value, now, sign["id"]),
            )
            _audit(conn, "outbound_sign", sign["id"], "ticket_issue",
                   f"签发出站票 {row['ticket']}，有效期至 {expire_value or '长期'}", actor)
            conn.commit()
            committed = True
            obj = resolve_on(conn, None, sign_id=sign["id"])
            return {"ok": True, "state": build_state(obj, conn)}
        finally:
            if not committed:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            conn.close()


def void_ticket(ref: Any = None, *, ticket: str | None = None, sign_id: int | None = None,
                actor: str = "system", reason: str = "正式作废注销") -> dict[str, Any]:
    _ensure_schema()
    pre = resolve(ref, ticket=ticket, sign_id=sign_id)
    sign = pre.get("sign")
    if not sign:
        raise GuardError("找不到出站签发主行，无法作废注销票据")
    key = _lock_key_for(pre)
    with key_lock(key), _WRITE_LOCK:
        conn = _connect()
        committed = False
        try:
            _begin_immediate(conn)
            row = conn.execute("SELECT * FROM outbound_sign WHERE id=?", (sign["id"],)).fetchone()
            if row is None:
                raise GuardError("出站签发主行不存在")
            now = now_iso()
            conn.execute(
                "UPDATE outbound_sign SET status='已作废', ticket_state='已作废', voided_at=?, void_reason=?, updated_at=? WHERE id=?",
                (now, reason or "正式作废注销", now, sign["id"]),
            )
            _audit(conn, "outbound_sign", sign["id"], "ticket_void",
                   f"出站票 {row['ticket']} 正式作废注销：{reason}", actor)
            conn.commit()
            committed = True
            obj = resolve_on(conn, None, sign_id=sign["id"])
            return {"ok": True, "state": build_state(obj, conn)}
        finally:
            if not committed:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            conn.close()


def sync_ticket_from_status(item_id: int, status: str, actor: str = "system") -> dict[str, Any]:
    """既有 /api/releases/<id>/status 写口与票据生命周期对齐。"""
    _ensure_schema()
    with _WRITE_LOCK:
        conn = _connect()
        try:
            _begin_immediate(conn)
            row = conn.execute("SELECT * FROM outbound_sign WHERE id=?", (item_id,)).fetchone()
            if row is None:
                raise GuardError("记录不存在")
            now = now_iso()
            if status in TICKET_VOID_STATUSES:
                conn.execute(
                    "UPDATE outbound_sign SET ticket_state='已作废', voided_at=COALESCE(voided_at,?), void_reason=COALESCE(void_reason,'状态口作废注销'), updated_at=? WHERE id=?",
                    (now, now, item_id),
                )
            elif status in TICKET_VALID_STATUSES:
                conn.execute(
                    "UPDATE outbound_sign SET ticket_state='有效', valid_from=COALESCE(valid_from,?), voided_at=NULL, void_reason=NULL, updated_at=? WHERE id=?",
                    (now, now, item_id),
                )
            elif status in TICKET_EXPIRED_STATUSES:
                conn.execute("UPDATE outbound_sign SET ticket_state='已过期', updated_at=? WHERE id=?", (now, item_id))
            conn.commit()
            obj = resolve_on(conn, None, sign_id=item_id)
            return build_state(obj, conn)
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# 会话卡片上的十六进制字节流试写：只进影子台账，永不叠正式对象键
# ---------------------------------------------------------------------------
def trial_write(ref: Any = None, hex_text: str = "", *, part_number: Any = None,
                actor: str = "system", note: str = "") -> dict[str, Any]:
    _ensure_schema()
    state = state_for_ref(ref)
    if state["ticket_valid"]:
        raise TicketActiveError(
            "有效出站票存续期内禁止字节流试写：" + state["identity"].get("ticket", "") + " 未作废，试写入口已关严",
            state=state,
        )
    hx = str(hex_text or "").strip().replace(" ", "")
    try:
        data = bytes.fromhex(hx) if hx else b""
    except ValueError as exc:
        raise GuardError("分片十六进制无法解析") from exc
    if not data:
        raise GuardError("试写字节流不能为空")
    if len(data) > 8_000_000:
        raise GuardError("试写块超过单片上限")
    digest = hashlib.md5(data).hexdigest()
    ident = state["identity"]
    trial_no = _gen_no("TR")
    now = now_iso()
    with _WRITE_LOCK:
        conn = _connect()
        try:
            _begin_immediate(conn)
            # 事务内按最新票据主行再判一次：封住“前置读票已失效 -> 取写锁期间票据被重新签发”
            # 的窄窗；只要票据在提交瞬间仍有效，试写一律按门闩拦下，绝不写影子行。
            obj_now = resolve_on(conn, ref)
            eff_now, _label_now, _why_now = ticket_evaluation(obj_now.get("sign"))
            if eff_now:
                st_now = build_state(obj_now, conn)
                raise TicketActiveError(
                    "有效出站票存续期内禁止字节流试写："
                    + str((obj_now.get("sign") or {}).get("ticket") or ident.get("ticket") or "")
                    + " 未作废，试写入口已关严",
                    state=st_now,
                )
            cur = conn.execute(
                "INSERT INTO trial_shard_record(trial_no, session_no, object_key, part_number, hex, byte_len, body_md5, "
                "record_kind, is_current, status, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (trial_no, ident.get("session_no") or "", ident.get("object_key"),
                 "" if part_number in (None, "") else str(part_number), hx, float(len(data)), digest,
                 "shadow_trial", 0, "试写影子", actor or "system", now),
            )
            trial_id = int(cur.lastrowid)
            conn.commit()
            row = _dict(conn.execute("SELECT * FROM trial_shard_record WHERE id=?", (trial_id,)).fetchone())
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()
    return {"ok": True, "trial": row, "current": False, "overlay_formal_key": False,
            "message": "试写块已写入影子台账，未叠加正式对象键；影子记录不冒充现行分片。", "state": state}


# ---------------------------------------------------------------------------
# 台账查询 / 对账
# ---------------------------------------------------------------------------
def list_records(limit: int = 100, outcome: str | None = None) -> list[dict[str, Any]]:
    _ensure_schema()
    conn = _connect()
    try:
        if outcome:
            rows = conn.execute(
                "SELECT * FROM rollback_record WHERE outcome=? ORDER BY id DESC LIMIT ?", (outcome, int(limit))
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM rollback_record ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_trial_records(limit: int = 100) -> list[dict[str, Any]]:
    _ensure_schema()
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM trial_shard_record ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def reconcile() -> dict[str, Any]:
    """票据主行 / 落盘边 / 会话边账实对齐核验。"""
    _ensure_schema()
    conn = _connect()
    try:
        states = all_states()
        violations: list[dict[str, Any]] = []
        aligned_items: list[dict[str, Any]] = []
        for st in states:
            item = {
                "object_key": st["identity"]["object_key"],
                "session_no": st["identity"]["session_no"],
                "ticket": st["identity"]["ticket"],
                "ticket_state": st["identity"]["ticket_state"],
                "ticket_valid": st["ticket_valid"],
                "session_status": st["identity"]["session_status"],
                "part_count": st["identity"]["part_count"],
                "marker": st["marker"],
                "aligned": st["aligned"],
            }
            aligned_items.append(item)
            for v in st["violations"]:
                violations.append({**v, "object_key": st["identity"]["object_key"], "session_no": st["identity"]["session_no"], "ticket": st["identity"]["ticket"]})
        illegal_success = conn.execute(
            "SELECT COUNT(*) AS c FROM rollback_record WHERE outcome='rolled_back' AND ticket_valid=1"
        ).fetchone()["c"]
        blocked = conn.execute("SELECT COUNT(*) AS c FROM rollback_record WHERE outcome='blocked'").fetchone()["c"]
        rolled_back = conn.execute("SELECT COUNT(*) AS c FROM rollback_record WHERE outcome='rolled_back'").fetchone()["c"]
        shadow_current = conn.execute("SELECT COUNT(*) AS c FROM trial_shard_record WHERE is_current=1").fetchone()["c"]
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        strategy = _strategy_value_on(conn)
        return {
            "ok": not violations and int(illegal_success) == 0 and int(shadow_current) == 0 and integrity == "ok",
            "generated_at": now_iso(),
            "strategy": strategy,
            "integrity_check": integrity,
            "object_count": len(states),
            "ticket_count": conn.execute("SELECT COUNT(*) AS c FROM outbound_sign").fetchone()["c"],
            "rollback_records": {"blocked": int(blocked), "rolled_back": int(rolled_back), "illegal_success_under_valid_ticket": int(illegal_success)},
            "trial_records": {"total": conn.execute("SELECT COUNT(*) AS c FROM trial_shard_record").fetchone()["c"], "mis_current": int(shadow_current)},
            "violations": violations,
            "objects": aligned_items,
            "summary_zh": "账实对齐：票据主行、落盘边、会话边一致" if not violations else f"发现 {len(violations)} 处跨表状态冲突，需先修复",
        }
    finally:
        conn.close()


def guard_board() -> dict[str, Any]:
    return {
        "title": "出站票据门闩",
        "principle": "有效出站票存续期内，出站签发详情、分片落盘队列、分片会话卡片一律拒绝试分片回退并收起/关严试写入口；票据正式作废注销后三处同时放开。",
        "notice_active": NOTICE_ACTIVE,
        "notice_open": NOTICE_OPEN,
        "strategy": get_strategy(),
        "states": all_states(),
        "records": list_records(30),
        "trial_records": list_trial_records(30),
        "reconcile": reconcile(),
    }
