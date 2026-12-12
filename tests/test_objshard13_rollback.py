# -*- coding: utf-8 -*-
"""objshard-13 验收测试：有效出站票 -> 禁止试分片逆向回退。

覆盖任务要求的三个切面与第二目标：
  失败测甲  test_failure_a_*            有效票下回退记录不得写成功（含 HTTP/通用 status 口/试写口）
  失败测乙  test_failure_b_*            对账/卡片状态不得把违规回退对象误标成可试写
  争用测    test_contention_*           签发详情与落盘队列两路并发抢同一有效票，互斥且零成功
  压测第二目标 test_hot_switch_stress_* 策略热修切换全程有效票回退零失败、账实对齐
另含：作废注销后三处放开的正向链路、过期放行、只读账号 403、三页静态挂载。
"""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------
def _handle(method, path, body=None, cookies=None):
    from http_core import handle

    return handle(method, path, body or {}, cookies or {}, {})


def _login(username="admin", password="admin123"):
    status, payload, _ctype, set_cookie, _clear, _redir = _handle(
        "POST", "/api/login", {"username": username, "password": password}
    )
    assert status == 200, payload
    data = json.loads(payload.decode("utf-8"))
    token = set_cookie[1] if set_cookie else data.get("token")
    return {"objshard_session": token}, data


@pytest.fixture()
def locked_lab(tmp_path, monkeypatch):
    """种子全链 OUT-OK/OPEN-1 -> MRG-OK -> ET-OK -> SES-OK，并把 OPEN-1 签成有效票。"""
    monkeypatch.setenv("OBJSHARD_DATA", str(tmp_path / "objshard13"))
    from http_core import boot

    boot()
    from services import outbound_guard as og
    from db import connect

    og.issue_ticket("OPEN-1", valid_days=30, actor="test-setup")
    with connect() as conn:
        session_id = conn.execute("SELECT id FROM shard_session WHERE session_no='SES-OK'").fetchone()["id"]
        part_ids = [r["id"] for r in conn.execute("SELECT id FROM shard_part WHERE session_no='SES-OK' ORDER BY id")]
        sign_id = conn.execute(
            "SELECT id FROM outbound_sign WHERE ticket='OPEN-1' ORDER BY id DESC LIMIT 1"
        ).fetchone()["id"]
    return {"og": og, "session_id": session_id, "part_ids": part_ids, "sign_id": sign_id,
            "ticket": "OPEN-1", "session_no": "SES-OK"}


def _edge_snapshot():
    from db import connect

    with connect() as conn:
        session_status = conn.execute("SELECT status FROM shard_session WHERE session_no='SES-OK'").fetchone()["status"]
        part_statuses = [r["status"] for r in conn.execute(
            "SELECT status FROM shard_part WHERE session_no='SES-OK' ORDER BY CAST(part_no AS INTEGER), id"
        )]
        rolled_ok = conn.execute(
            "SELECT COUNT(*) AS c FROM rollback_record WHERE outcome='rolled_back' AND ticket_valid=1"
        ).fetchone()["c"]
        rolled_any = conn.execute("SELECT COUNT(*) AS c FROM rollback_record WHERE outcome='rolled_back'").fetchone()["c"]
        blocked = conn.execute("SELECT COUNT(*) AS c FROM rollback_record WHERE outcome='blocked'").fetchone()["c"]
        trials = conn.execute("SELECT COUNT(*) AS c FROM trial_shard_record").fetchone()["c"]
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    return {
        "session_status": session_status,
        "part_statuses": part_statuses,
        "illegal_rolled": int(rolled_ok),
        "rolled_any": int(rolled_any),
        "blocked": int(blocked),
        "trials": int(trials),
        "integrity": integrity,
    }


# ---------------------------------------------------------------------------
# 失败测甲：票仍有效，试分片回退记录不得写成功
# ---------------------------------------------------------------------------
def test_failure_a_service_layer_blocks_without_success_record(locked_lab):
    og = locked_lab["og"]
    before = _edge_snapshot()
    assert before["session_status"] == "进行中"
    assert before["part_statuses"] == ["已核对", "已核对"]

    with pytest.raises(og.TicketActiveError) as excinfo:
        og.back_to_trial("OPEN-1", source="parts", actor="甲测")
    assert excinfo.value.code == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"
    assert excinfo.value.http_status == 409
    assert excinfo.value.state["trial_writable"] is False

    after = _edge_snapshot()
    # 主行与落盘边原封不动
    assert after["session_status"] == "进行中"
    assert after["part_statuses"] == ["已核对", "已核对"]
    # 没有任何“有效票下回退成功”记录，也没有任何成功回退
    assert after["illegal_rolled"] == 0
    assert after["rolled_any"] == 0
    # 拦截留痕一条（blocked 台账 + 审计），但绝不冒充回退成功
    assert after["blocked"] == 1
    assert after["trials"] == 0
    assert after["integrity"] == "ok"


def test_failure_a_http_three_mouths_all_block(locked_lab):
    cookies, _me = _login("admin")

    # 1) 专用回退口（落盘队列来源）
    status, payload, _ctype, *_ = _handle(
        "POST", "/api/rollback/back", {"ref": "OPEN-1", "source": "parts"}, cookies
    )
    assert status == 409, payload
    body = json.loads(payload.decode())
    assert body["code"] == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"
    assert "禁止" in body["error"] and "出站票" in body["error"]
    assert body["state"]["ticket_valid"] is True

    # 2) 既有通用状态口：会话 -> 试分片
    status, payload, *_ = _handle(
        "POST", f"/api/sessions/{locked_lab['session_id']}/status", {"status": "试分片"}, cookies
    )
    assert status == 409, payload
    assert json.loads(payload.decode())["code"] == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"

    # 3) 既有通用状态口：落盘行 -> 试分片
    pid = locked_lab["part_ids"][0]
    status, payload, *_ = _handle(
        "POST", f"/api/parts/{pid}/status", {"status": "试分片"}, cookies
    )
    assert status == 409, payload
    assert json.loads(payload.decode())["code"] == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"

    # 3b) 出站签发详情的既有状态口：票据主行 -> 试分片（签发侧逆向口同样封死）
    status, payload, *_ = _handle(
        "POST", f"/api/releases/{locked_lab['sign_id']}/status", {"status": "试分片"}, cookies
    )
    assert status == 409, payload
    rel_body = json.loads(payload.decode())
    assert rel_body["code"] == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"

    # 4) 会话卡片的十六进制试写口
    status, payload, *_ = _handle(
        "POST", "/api/rollback/trial-write", {"ref": "SES-OK", "hex": "6162636465663738"}, cookies
    )
    assert status == 409, payload
    assert json.loads(payload.decode())["code"] == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"

    snap = _edge_snapshot()
    assert snap["session_status"] == "进行中"
    assert snap["part_statuses"] == ["已核对", "已核对"]
    assert snap["rolled_any"] == 0
    assert snap["illegal_rolled"] == 0
    assert snap["trials"] == 0
    # 仅专用回退口的一次调用写了 blocked 台账；三个通用状态口与试写口只校验留异常。
    assert snap["blocked"] == 1
    # 票据主行自身也没有被改成试分片（issue_ticket 已把 status 置为已签发）
    from db import connect

    with connect() as conn:
        sign_status = conn.execute(
            "SELECT status, ticket_state FROM outbound_sign WHERE id=?", (locked_lab["sign_id"],)
        ).fetchone()
    assert sign_status["status"] == "已签发"
    assert sign_status["ticket_state"] == "有效"


def test_failure_a_release_detail_mouth_blocks_too(locked_lab):
    """签发详情侧的回退按钮走同一核心：source=releases。"""
    cookies, _ = _login("admin")
    status, payload, *_ = _handle(
        "POST", "/api/rollback/back-to-trial",
        {"ticket": "OPEN-1", "source": "releases", "reason": "甲测签发详情口"},
        cookies,
    )
    assert status == 409
    assert json.loads(payload.decode())["state"]["surfaces"]["releases"]["reject_rollback"] is True
    assert _edge_snapshot()["rolled_any"] == 0


# ---------------------------------------------------------------------------
# 失败测乙：对账/卡片不得把违规回退对象误标成可试写
# ---------------------------------------------------------------------------
def test_failure_b_reconcile_never_marks_violating_object_trial_writable(locked_lab):
    og = locked_lab["og"]
    from db import connect

    # 模拟旧缺陷已经把脏状态写进库：有效票 + 会话试分片标记 + 一条非法成功台账
    # + 一条被错标 current 的影子记录。
    with connect() as conn:
        conn.execute("UPDATE shard_session SET status='试分片' WHERE session_no='SES-OK'")
        conn.execute(
            "INSERT INTO rollback_record(rollback_no, ticket, session_no, object_key, source, outcome, "
            "ticket_valid, strategy, reason, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("RB-BUG-0001", "OPEN-1", "SES-OK", "reports/2026/daily.bin", "parts", "rolled_back",
             1, "legacy", "旧缺陷写入的违规回退", "buggy", "2026-12-12T01:00:00+08:00"),
        )
        conn.execute(
            "INSERT INTO trial_shard_record(trial_no, session_no, object_key, hex, byte_len, body_md5, "
            "record_kind, is_current, status, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("TR-BUG-0001", "SES-OK", "reports/2026/daily.bin", "00", 1.0, "x" * 32,
             "shadow_trial", 1, "试写影子", "buggy", "2026-12-12T01:01:00+08:00"),
        )
        conn.commit()

    st = og.state_for_ref("OPEN-1")
    # 关键断言：即使会话主行已是“试分片”，只要票有效，卡片入口就必须是锁死/不可写。
    assert st["ticket_valid"] is True
    assert st["trial_writable"] is False
    assert st["rollback_allowed"] is False
    assert st["entry_mode"] == "locked"
    assert st["outbound_locked"] is True
    codes = {v["code"] for v in st["violations"]}
    assert "VALID_TICKET_WITH_TRIAL_MARKER" in codes
    assert "ILLEGAL_ROLLBACK_UNDER_VALID_TICKET" in codes
    assert "SHADOW_TRIAL_AS_CURRENT" in codes
    assert st["aligned"] is False

    report = og.reconcile()
    assert report["ok"] is False
    assert report["rollback_records"]["illegal_success_under_valid_ticket"] == 1
    assert report["trial_records"]["mis_current"] == 1
    assert any(v["code"] == "VALID_TICKET_WITH_TRIAL_MARKER" for v in report["violations"])

    # HTTP 侧会话卡片数据源同样给 locked 口径
    cookies, _ = _login("admin")
    status, payload, *_ = _handle("GET", "/api/rollback/states", None, cookies)
    assert status == 200
    items = json.loads(payload.decode())["items"]
    target = next(s for s in items if (s["identity"].get("ticket") == "OPEN-1"))
    assert target["trial_writable"] is False
    assert target["entry_mode"] == "locked"
    assert target["marker"].startswith("已出站") or "冲突" in target["marker"]

    status, payload, *_ = _handle("GET", "/api/rollback/reconcile", None, cookies)
    assert status == 200
    assert json.loads(payload.decode())["ok"] is False


def test_failure_b_frontend_three_pages_share_gate_contract(locked_lab):
    """静态切面：三页都挂说明、挂门闩脚本，会话卡片含十六进制试写入口与锁态渲染。"""
    releases_html = (FRONTEND / "releases.html").read_text(encoding="utf-8")
    parts_html = (FRONTEND / "parts.html").read_text(encoding="utf-8")
    sessions_html = (FRONTEND / "sessions.html").read_text(encoding="utf-8")
    guard_js = (FRONTEND / "js" / "guard.js").read_text(encoding="utf-8")
    releases_js = (FRONTEND / "js" / "pages" / "releases.js").read_text(encoding="utf-8")
    parts_js = (FRONTEND / "js" / "pages" / "parts.js").read_text(encoding="utf-8")
    sessions_js = (FRONTEND / "js" / "pages" / "sessions.js").read_text(encoding="utf-8")
    css = (FRONTEND / "css" / "objshard.css").read_text(encoding="utf-8")

    # 三个页面都引入共用门闩脚本并挂载对应切面
    for html, page_js, mode, container, phrase in [
        (releases_html, releases_js, "releases", "guard-release-list", "出站签发详情 · 票据门闩"),
        (parts_html, parts_js, "parts", "guard-queue-list", "分片落盘队列 · 回退门闩"),
        (sessions_html, sessions_js, "sessions", "guard-session-cards", "分片会话卡片 · 试写入口门闩"),
    ]:
        assert "/static/js/guard.js" in html
        assert f'OSGuard.mount("{mode}"' in page_js
        assert f'id="{container}"' in html
        assert phrase in html

    # 三页都要有“已出站禁止回退 / 有效票”级别的说明文案（guard.js 内置同源口径，
    # 运行时也由 /api/rollback/board 的 notice_active 下发）
    assert "已出站禁止回退" in guard_js
    assert "出站票仍在有效期内" in guard_js
    from services.outbound_guard import NOTICE_ACTIVE

    assert "出站票仍在有效期内" in NOTICE_ACTIVE
    assert "正式作废注销" in guard_js

    # 会话卡片的十六进制字节流试写入口存在，且其开关只认 ticket_valid / trial_writable
    assert "十六进制字节流试写入口" in guard_js
    assert "/api/rollback/trial-write" in guard_js
    assert "st.ticket_valid" in guard_js and "trial_writable" in guard_js
    assert 'data-guard-act="trial"' in guard_js
    # 锁定态样式存在
    assert ".trial-entry.locked" in css and ".guard-banner.locked" in css

    # 经静态路由也能取到门闩脚本与三个页面
    status, payload, ctype, *_ = _handle("GET", "/static/js/guard.js", None, {})
    assert status == 200 and "javascript" in ctype and b"OSGuard" in payload
    for page in ("releases.html", "parts.html", "sessions.html"):
        status, payload, ctype, *_ = _handle("GET", "/" + page, None, {})
        # 未登录访问 html 会 302 跳登录；带 admin cookie 才是 200
        assert status in (200, 302)
    cookies, _ = _login("admin")
    for page, needle in [
        ("releases.html", "guard-release-list"),
        ("parts.html", "guard-queue-list"),
        ("sessions.html", "guard-session-cards"),
    ]:
        status, payload, ctype, *_ = _handle("GET", "/" + page, None, cookies)
        assert status == 200, page
        assert needle.encode() in payload


# ---------------------------------------------------------------------------
# 争用失败测：两路并发（签发详情 + 落盘队列）抢同一张有效票
# ---------------------------------------------------------------------------
def test_contention_two_surfaces_same_valid_ticket_service(locked_lab):
    og = locked_lab["og"]
    workers = 8
    barrier = threading.Barrier(workers)
    results: list[tuple[str, str]] = []
    results_lock = threading.Lock()

    def worker(idx: int):
        source = "releases" if idx % 2 == 0 else "parts"
        barrier.wait()
        try:
            og.back_to_trial("OPEN-1", source=source, actor=f"争用-{idx}")
            with results_lock:
                results.append(("success", source))
        except og.TicketActiveError:
            with results_lock:
                results.append(("blocked", source))
        except Exception as exc:  # 任何其它异常都是互斥/事务缺陷
            with results_lock:
                results.append(("error", f"{source}:{type(exc).__name__}:{exc}"))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))

    assert len(results) == workers
    assert all(outcome == "blocked" for outcome, _src in results), results
    assert sum(1 for _o, src in results if src == "releases") == workers // 2
    assert sum(1 for _o, src in results if src == "parts") == workers // 2

    snap = _edge_snapshot()
    assert snap["session_status"] == "进行中"  # 试分片主行没有被任何一路覆盖
    assert snap["part_statuses"] == ["已核对", "已核对"]
    assert snap["rolled_any"] == 0 and snap["illegal_rolled"] == 0
    assert snap["blocked"] == workers  # 每路一条拦截留痕，互不丢记录
    assert snap["integrity"] == "ok"
    report = og.reconcile()
    assert report["ok"] is True


def test_contention_http_two_sessions_race_same_ticket(locked_lab):
    cookies, _ = _login("admin")
    workers = 6
    barrier = threading.Barrier(workers)
    statuses: list[int] = []
    status_lock = threading.Lock()

    def worker(idx: int):
        barrier.wait()
        path = "/api/rollback/back" if idx % 2 == 0 else "/api/rollback/back-to-trial"
        body = {"ref": "OPEN-1", "source": "releases" if idx % 2 == 0 else "parts"}
        status, payload, *_ = _handle("POST", path, body, cookies)
        with status_lock:
            statuses.append(status)
            if status != 409:
                statuses.append(-1)  # 附带标记，便于断言输出
                print("unexpected", status, payload[:300])

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))

    assert all(s == 409 for s in statuses), statuses
    snap = _edge_snapshot()
    assert snap["rolled_any"] == 0
    assert snap["session_status"] == "进行中"


# ---------------------------------------------------------------------------
# 第二目标：策略热修切换压测，有效票回退全程零失败
# ---------------------------------------------------------------------------
def test_hot_switch_strategy_stress_zero_illegal_success(locked_lab):
    og = locked_lab["og"]
    modes = ["ticket_locked", "shadow", "legacy_reset"]
    stop = threading.Event()
    switch_count = {"n": 0}
    switch_lock = threading.Lock()

    def toggler():
        i = 0
        while not stop.is_set():
            mode = modes[i % len(modes)]
            og.set_strategy(mode, actor="热修压测")
            with switch_lock:
                switch_count["n"] += 1
            i += 1
            stop.wait(0.002)

    toggle_thread = threading.Thread(target=toggler, daemon=True)
    toggle_thread.start()

    workers = 10
    rounds = 60
    attempts = {"n": 0, "blocked": 0, "success": 0, "error": 0}
    stats_lock = threading.Lock()
    errors: list[str] = []

    def hammer(worker_id: int):
        for i in range(rounds):
            source = ("releases", "parts", "sessions")[(worker_id + i) % 3]
            try:
                og.back_to_trial("OPEN-1", source=source, actor=f"压测-{worker_id}-{i}")
                with stats_lock:
                    attempts["n"] += 1
                    attempts["success"] += 1
            except og.TicketActiveError:
                with stats_lock:
                    attempts["n"] += 1
                    attempts["blocked"] += 1
            except Exception as exc:  # 压测中任何非门闩异常都算失败
                with stats_lock:
                    attempts["n"] += 1
                    attempts["error"] += 1
                    errors.append(f"{type(exc).__name__}: {exc}")

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(hammer, range(workers)))
    stop.set()
    toggle_thread.join(timeout=5)

    total = workers * rounds
    assert attempts["n"] == total
    assert attempts["success"] == 0, f"出现 {attempts['success']} 次有效票回退成功"
    assert attempts["error"] == 0, errors[:5]
    assert attempts["blocked"] == total
    assert switch_count["n"] > 10  # 热修确实在持续切换

    snap = _edge_snapshot()
    assert snap["session_status"] == "进行中"
    assert snap["part_statuses"] == ["已核对", "已核对"]
    assert snap["rolled_any"] == 0 and snap["illegal_rolled"] == 0
    assert snap["integrity"] == "ok"
    report = og.reconcile()
    assert report["ok"] is True, report["violations"]
    # 策略最终停在某个已知模式，且门闩恒 hard
    strategy = og.get_strategy()
    assert strategy["current"] in modes
    assert strategy["ticket_guard"] == "hard"


def test_hot_switch_via_http_during_load(locked_lab):
    """通过 HTTP 热修策略的同时并发打回退口，同样零放行。"""
    cookies, _ = _login("admin")
    stop = threading.Event()

    def switcher():
        modes = ["ticket_locked", "shadow", "legacy_reset"]
        i = 0
        while not stop.is_set():
            status, _p, *_ = _handle(
                "POST", "/api/rollback/strategy", {"strategy": modes[i % 3]}, cookies
            )
            assert status == 200
            i += 1
            stop.wait(0.001)

    t = threading.Thread(target=switcher, daemon=True)
    t.start()
    bad: list[int] = []
    lock = threading.Lock()

    def hit(i):
        status, payload, *_ = _handle(
            "POST", "/api/rollback/back",
            {"ref": "OPEN-1", "source": ["releases", "parts", "sessions"][i % 3]}, cookies,
        )
        if status != 409:
            with lock:
                bad.append(status)
                print("bad http status", status, payload[:200])

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(hit, range(120)))
    stop.set()
    t.join(timeout=5)
    assert bad == []
    assert _edge_snapshot()["rolled_any"] == 0


# ---------------------------------------------------------------------------
# 正向链路：作废注销 -> 三页放开 -> 回退 -> 影子试写；过期同样放开
# ---------------------------------------------------------------------------
def test_void_then_reopen_rollback_and_shadow_trial(locked_lab):
    og = locked_lab["og"]
    cookies, _ = _login("admin")

    # 作废前确认锁死
    st = og.state_for_ref("OPEN-1")
    assert st["trial_writable"] is False

    status, payload, *_ = _handle(
        "POST", "/api/rollback/void", {"ref": "OPEN-1", "reason": "验收作废注销"}, cookies
    )
    assert status == 200, payload
    body = json.loads(payload.decode())
    assert body["state"]["ticket_valid"] is False
    assert body["state"]["trial_writable"] is True

    # 落盘队列口回退成功，跨表一致
    status, payload, *_ = _handle(
        "POST", "/api/rollback/back", {"ref": "OPEN-1", "source": "parts"}, cookies
    )
    assert status == 200, payload
    rb = json.loads(payload.decode())
    assert rb["ok"] is True and rb["rollback_no"].startswith("RB-")

    snap = _edge_snapshot()
    assert snap["session_status"] == "试分片"
    assert snap["part_statuses"] == ["试分片", "试分片"]
    assert snap["rolled_any"] == 1

    # 会话卡片十六进制试写：成功但只进影子台账，is_current=0
    status, payload, *_ = _handle(
        "POST", "/api/rollback/trial-write",
        {"ref": "SES-OK", "hex": "6162636465663738", "part_number": 9}, cookies,
    )
    assert status == 200, payload
    tw = json.loads(payload.decode())
    assert tw["trial"]["is_current"] == 0
    assert tw["overlay_formal_key"] is False

    report = og.reconcile()
    assert report["ok"] is True, report["violations"]
    assert report["trial_records"]["mis_current"] == 0
    # 2 条正式边快照 + 1 条影子试写
    assert report["trial_records"]["total"] >= 3


def test_expired_ticket_allows_rollback(tmp_path, monkeypatch):
    monkeypatch.setenv("OBJSHARD_DATA", str(tmp_path / "expired"))
    from http_core import boot

    boot()
    from services import outbound_guard as og

    og.issue_ticket("OPEN-1", expires_at="2020-01-01T00:00:00+08:00", actor="test")
    st = og.state_for_ref("OPEN-1")
    assert st["ticket_valid"] is False
    assert st["identity"]["ticket_state"] == "已过期"
    assert st["trial_writable"] is True
    out = og.back_to_trial("OPEN-1", source="sessions", actor="过期测试")
    assert out["ok"] is True
    assert og.reconcile()["ok"] is True


def test_observer_role_cannot_write_but_can_read(locked_lab):
    _admin, _ = _login("admin")
    obs, _ = _login("observer")

    status, _payload, *_ = _handle("GET", "/api/rollback/board", None, obs)
    assert status == 200
    status, payload, *_ = _handle(
        "POST", "/api/rollback/back", {"ref": "OPEN-1", "source": "parts"}, obs
    )
    assert status == 403
    assert "只读" in json.loads(payload.decode())["error"]
    status, payload, *_ = _handle(
        "POST", "/api/rollback/void", {"ref": "OPEN-1"}, obs
    )
    assert status == 403
    # observer 的被拒没有产生任何回退成功
    assert _edge_snapshot()["rolled_any"] == 0


def test_unauthenticated_guard_routes_401():
    status, _p, *_ = _handle("GET", "/api/rollback/board", None, {})
    assert status == 401
    status, _p, *_ = _handle("POST", "/api/rollback/back", {"ref": "OPEN-1"}, {})
    assert status == 401
