#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""objshard-13 交卷前独立核验脚本（仅依赖标准库 + backend）。

按任务要求的三个切面 + 策略热修压测执行，全部断言通过才以 0 退出：
  失败测甲  有效票存续期，试分片回退记录不得写成功（服务核心 + 台账/三边断言）
  失败测乙  人为植入旧缺陷脏数据后，对账/规范页态仍把对象判为 locked、不可试写
  争用测    签发详情(releases) 与 落盘队列(parts) 两路屏障并发抢同一有效票
  热修压测  多线程持续回退 + 单线程高频热修切换三种策略，全程零放行/零异常
  生命周期  正式作废注销后三处放开：回退成功、落盘边一致、影子试写 is_current=0

用法：
  PYTHONPATH=backend python scripts/verify_objshard13.py [--workers 12] [--rounds 120]
  OBJSHARD_DATA=/data python scripts/verify_objshard13.py   # 也可指向容器/指定库
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("OBJSHARD_DATA", tempfile.mkdtemp(prefix="objshard13_verify_"))
os.environ.setdefault("LAB_FRONTEND", str(ROOT / "frontend"))

from db import connect  # noqa: E402
from http_core import boot  # noqa: E402
from services import outbound_guard as og  # noqa: E402


class Report:
    def __init__(self) -> None:
        self.checks: list[tuple[str, bool, str]] = []
        self.started = time.time()

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""), flush=True)
        return bool(ok)

    def section(self, title: str) -> None:
        print("\n" + "=" * 78 + f"\n{title}\n" + "=" * 78, flush=True)

    def summary(self) -> int:
        passed = sum(1 for _, ok, _ in self.checks if ok)
        total = len(self.checks)
        dt = time.time() - self.started
        print("\n" + "-" * 78)
        for name, ok, detail in self.checks:
            if not ok:
                print(f"  未通过：{name} {detail}")
        print(f"核验 {passed}/{total} 项通过，用时 {dt:.1f}s；"
              f"结论：{'全部满足 objshard-13 铁律（零失败）' if passed == total else '存在失败项，禁止收工'}")
        return 0 if passed == total else 1


def edge_snapshot() -> dict:
    with connect() as conn:
        return {
            "session_status": conn.execute(
                "SELECT status FROM shard_session WHERE session_no='SES-OK'").fetchone()["status"],
            "part_statuses": [r["status"] for r in conn.execute(
                "SELECT status FROM shard_part WHERE session_no='SES-OK' ORDER BY CAST(part_no AS INTEGER), id")],
            "illegal_rolled": int(conn.execute(
                "SELECT COUNT(*) c FROM rollback_record WHERE outcome='rolled_back' AND ticket_valid=1").fetchone()["c"]),
            "rolled_any": int(conn.execute(
                "SELECT COUNT(*) c FROM rollback_record WHERE outcome='rolled_back'").fetchone()["c"]),
            "blocked": int(conn.execute(
                "SELECT COUNT(*) c FROM rollback_record WHERE outcome='blocked'").fetchone()["c"]),
            "trials": int(conn.execute("SELECT COUNT(*) c FROM trial_shard_record").fetchone()["c"]),
            "mis_current": int(conn.execute(
                "SELECT COUNT(*) c FROM trial_shard_record WHERE is_current=1").fetchone()["c"]),
            "integrity": conn.execute("PRAGMA integrity_check").fetchone()[0],
        }


def facet_a(rep: Report) -> None:
    rep.section("失败测甲：有效票存续期，回退记录不得写成功")
    og.issue_ticket("OPEN-1", valid_days=30, actor="verify-setup")
    snap0 = edge_snapshot()
    rep.check("种子三边处于正式定档态", snap0["session_status"] == "进行中"
              and snap0["part_statuses"] == ["已核对", "已核对"], str(snap0))

    raised = 0
    for source in ("releases", "parts", "sessions", "api"):
        try:
            og.back_to_trial("OPEN-1", source=source, actor=f"甲-{source}")
        except og.TicketActiveError as exc:
            raised += 1
            assert exc.code == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN" and exc.http_status == 409
        except Exception as exc:  # noqa: BLE001
            rep.check(f"甲/{source} 仅抛 TicketActiveError", False, f"{type(exc).__name__}: {exc}")
    rep.check("四个来源的回退全部被 409 门闩拦截", raised == 4, f"raised={raised}")

    # 试写口同样封死
    try:
        og.trial_write("SES-OK", "61626364", actor="甲")
        rep.check("甲/会话卡片试写口被拦", False, "试写成功了")
    except og.TicketActiveError:
        rep.check("甲/会话卡片试写口被拦", True, "TICKET_ACTIVE_ROLLBACK_FORBIDDEN")

    snap = edge_snapshot()
    rep.check("会话边未被改成试分片", snap["session_status"] == "进行中", snap["session_status"])
    rep.check("落盘边两行仍为已核对", snap["part_statuses"] == ["已核对", "已核对"], str(snap["part_statuses"]))
    rep.check("无有效票下的成功回退记录", snap["illegal_rolled"] == 0, str(snap["illegal_rolled"]))
    rep.check("无任何成功回退记录", snap["rolled_any"] == 0, str(snap["rolled_any"]))
    rep.check("有效票期无影子试写记录", snap["trials"] == 0, str(snap["trials"]))
    rep.check("SQLite integrity_check=ok", snap["integrity"] == "ok", snap["integrity"])
    rep.check("对账结论对齐", og.reconcile()["ok"] is True)


def facet_contention(rep: Report, workers: int = 16) -> None:
    rep.section(f"争用失败测：{workers} 路（签发详情+落盘队列）屏障并发抢同一有效票")
    barrier = threading.Barrier(workers)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        source = "releases" if i % 2 == 0 else "parts"
        barrier.wait()
        try:
            og.back_to_trial("OPEN-1", source=source, actor=f"争用-{i}")
            with lock:
                outcomes.append("success")
        except og.TicketActiveError:
            with lock:
                outcomes.append("blocked")
        except Exception as exc:  # noqa: BLE001
            with lock:
                outcomes.append(f"error:{type(exc).__name__}:{exc}")

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))
    dt = time.time() - t0
    rep.check(f"{workers} 路并发全部为 blocked", len(outcomes) == workers
              and all(o == "blocked" for o in outcomes), f"{outcomes[:5]}... 用时 {dt:.2f}s")
    snap = edge_snapshot()
    rep.check("争用后会话主行未被覆盖为试分片", snap["session_status"] == "进行中", snap["session_status"])
    rep.check("争用后落盘边未被覆盖", snap["part_statuses"] == ["已核对", "已核对"], str(snap["part_statuses"]))
    rep.check("争用零成功回退/零非法台账", snap["rolled_any"] == 0 and snap["illegal_rolled"] == 0, str(snap))
    rep.check(f"每条拦截均留痕（blocked={snap['blocked']}）", snap["blocked"] >= workers, f"blocked={snap['blocked']}")
    rep.check("争用后账实对齐", og.reconcile()["ok"] is True)


def facet_hot_switch_stress(rep: Report, workers: int, rounds: int) -> None:
    total = workers * rounds
    rep.section(f"第二目标 · 策略热修压测：{workers} 线程 × {rounds} 次 = {total} 回退尝试，"
                 f"另有高频策略热修线程（三模式循环）")
    modes = ["ticket_locked", "shadow", "legacy_reset"]
    stop = threading.Event()
    switch_count = {"n": 0}
    switch_lock = threading.Lock()
    switch_errors: list[str] = []

    def toggler() -> None:
        i = 0
        while not stop.is_set():
            try:
                og.set_strategy(modes[i % len(modes)], actor="热修压测")
                with switch_lock:
                    switch_count["n"] += 1
            except Exception as exc:  # noqa: BLE001
                switch_errors.append(f"{type(exc).__name__}: {exc}")
            i += 1
            stop.wait(0.001)

    t = threading.Thread(target=toggler, name="strategy-hot-switch", daemon=True)
    t.start()
    stats = {"blocked": 0, "success": 0, "error": 0}
    stats_lock = threading.Lock()
    errors: list[str] = []

    def hammer(wid: int) -> None:
        for i in range(rounds):
            source = ("releases", "parts", "sessions")[(wid + i) % 3]
            try:
                og.back_to_trial("OPEN-1", source=source, actor=f"压测-{wid}-{i}")
                with stats_lock:
                    stats["success"] += 1
            except og.TicketActiveError:
                with stats_lock:
                    stats["blocked"] += 1
            except Exception as exc:  # noqa: BLE001
                with stats_lock:
                    stats["error"] += 1
                    errors.append(f"{type(exc).__name__}: {exc}")

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(hammer, range(workers)))
    stop.set()
    t.join(timeout=10)
    dt = time.time() - t0

    rep.check(f"压测尝试总数={total} 全部执行", stats["blocked"] + stats["success"] + stats["error"] == total, str(stats))
    rep.check("热修切换确实持续发生（>50 次）", switch_count["n"] > 50, f"switches={switch_count['n']}")
    rep.check("热修线程自身零异常", not switch_errors, str(switch_errors[:3]))
    rep.check("★ 有效票下回退成功数 = 0（零放行）", stats["success"] == 0, str(stats))
    rep.check("★ 压测过程零非门闩异常（零失败）", stats["error"] == 0, str(errors[:3]))
    rep.check("全部尝试均被门闩拦截", stats["blocked"] == total, f"blocked={stats['blocked']}/{total}，用时 {dt:.1f}s")
    snap = edge_snapshot()
    rep.check("压测后会话边仍为进行中", snap["session_status"] == "进行中")
    rep.check("压测后落盘边仍为已核对×2", snap["part_statuses"] == ["已核对", "已核对"])
    rep.check("压测后无成功/非法回退台账", snap["rolled_any"] == 0 and snap["illegal_rolled"] == 0)
    rep.check("压测后 integrity_check=ok", snap["integrity"] == "ok")
    report = og.reconcile()
    rep.check("压测后对账 ok（票据主行/落盘边/会话边账实对齐）", report["ok"] is True,
              f"violations={[v['code'] for v in report['violations']]}")
    rep.check("门闩策略恒为 hard", og.get_strategy()["ticket_guard"] == "hard")


def facet_b_tamper(rep: Report) -> None:
    rep.section("失败测乙：植入旧缺陷脏数据（有效票+试分片会话+非法成功台账+影子冒充现行）")
    # 用独立的干净库复刻“缺陷已落库”的现场，避免污染前面已作废放开的主库。
    tamper_dir = tempfile.mkdtemp(prefix="objshard13_tamper_")
    os.environ["OBJSHARD_DATA"] = tamper_dir
    boot()
    og.issue_ticket("OPEN-1", valid_days=30, actor="verify-b-setup")
    with connect() as conn:
        conn.execute("UPDATE shard_session SET status='试分片' WHERE session_no='SES-OK'")
        conn.execute(
            "INSERT INTO rollback_record(rollback_no, ticket, session_no, object_key, source, outcome, "
            "ticket_valid, strategy, reason, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("RB-BUG-VERIFY", "OPEN-1", "SES-OK", "reports/2026/daily.bin", "parts", "rolled_back",
             1, "legacy", "核验脚本植入的违规回退", "buggy", "2026-12-12T01:00:00+08:00"))
        conn.execute(
            "INSERT INTO trial_shard_record(trial_no, session_no, object_key, hex, byte_len, body_md5, "
            "record_kind, is_current, status, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("TR-BUG-VERIFY", "SES-OK", "reports/2026/daily.bin", "00", 1.0, "a" * 32,
             "shadow_trial", 1, "试写影子", "buggy", "2026-12-12T01:01:00+08:00"))
        conn.commit()
    st = og.state_for_ref("OPEN-1")
    codes = {v["code"] for v in st["violations"]}
    rep.check("对账页态仍认定票有效", st["ticket_valid"] is True)
    rep.check("★ 违规对象 trial_writable 仍为 False（卡片不会误标可写）", st["trial_writable"] is False,
              f"entry_mode={st['entry_mode']}")
    rep.check("入口模式恒为 locked", st["entry_mode"] == "locked")
    rep.check("检出 VALID_TICKET_WITH_TRIAL_MARKER", "VALID_TICKET_WITH_TRIAL_MARKER" in codes, str(codes))
    rep.check("检出 ILLEGAL_ROLLBACK_UNDER_VALID_TICKET", "ILLEGAL_ROLLBACK_UNDER_VALID_TICKET" in codes)
    rep.check("检出 SHADOW_TRIAL_AS_CURRENT", "SHADOW_TRIAL_AS_CURRENT" in codes)
    report = og.reconcile()
    rep.check("对账结论 ok=False 且非法成功=1/影子冒充=1",
              report["ok"] is False
              and report["rollback_records"]["illegal_success_under_valid_ticket"] >= 1
              and report["trial_records"]["mis_current"] >= 1)


def facet_reopen(rep: Report) -> None:
    rep.section("正向链路：正式作废注销 -> 三页放开 -> 回退 -> 影子试写")
    out = og.void_ticket("OPEN-1", actor="verify-void", reason="核验：正式作废注销")
    rep.check("作废后 ticket_valid=False / trial_writable=True",
               out["state"]["ticket_valid"] is False and out["state"]["trial_writable"] is True)
    rb = og.back_to_trial("OPEN-1", source="parts", actor="verify-reopen")
    rep.check("作废后回退成功并生成 RB 台账", rb["ok"] is True and str(rb["rollback_no"]).startswith("RB-"))
    snap = edge_snapshot()
    rep.check("会话边一致退回试分片", snap["session_status"] == "试分片", snap["session_status"])
    rep.check("落盘边随会话一致重置为试分片", snap["part_statuses"] == ["试分片", "试分片"], str(snap["part_statuses"]))
    tw = og.trial_write("SES-OK", "6162636465663738", part_number=9, actor="verify-trial")
    rep.check("试写成功但只进影子台账 is_current=0、不叠正式键",
              tw["ok"] is True and tw["trial"]["is_current"] == 0 and tw["overlay_formal_key"] is False)
    report = og.reconcile()
    rep.check("放开链路后对账仍对齐（mis_current=0）", report["ok"] is True, str(report["violations"]))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--rounds", type=int, default=120)
    parser.add_argument("--contention-workers", type=int, default=16)
    args = parser.parse_args()

    print(f"OBJSHARD_DATA={os.environ['OBJSHARD_DATA']}")
    boot()
    rep = Report()
    facet_a(rep)
    facet_contention(rep, args.contention_workers)
    facet_hot_switch_stress(rep, args.workers, args.rounds)
    facet_reopen(rep)
    facet_b_tamper(rep)  # 最后植入脏数据，验证对账/卡片的反误标能力
    return rep.summary()


if __name__ == "__main__":
    raise SystemExit(main())
