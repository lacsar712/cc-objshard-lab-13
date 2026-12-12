#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""objshard-13 真实 HTTP 端到端核验：拉起当前代码的 Tornado 服务，
用真实 TCP/HTTP + 登录 Cookie 走完三页静态挂载、门闩 409、并发争用、
策略热修压测、作废放开、回退与影子试写、对账对齐全链路。

与 tests/test_objshard13_rollback.py 的区别：本脚本经过真实 Socket、
Tornado Bridge、Cookie/Token 鉴权与静态文件挂载，不是进程内 handle 直调。

用法：
  /tmp/osvenv/bin/python scripts/live_e2e_obj13.py
  （可选 --port 15312；默认随机空闲端口；服务日志写 /workspace/.obj13_live_server.log）
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COOKIE = "objshard_session"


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
        print(f"Live E2E 核验 {passed}/{total} 项通过，用时 {dt:.1f}s；"
              f"结论：{'真实 HTTP 三页面与门闩全链路满足 objshard-13 铁律' if passed == total else '存在失败项，禁止收工'}")
        return 0 if passed == total else 1


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return int(port)


def call(port: int, method: str, path: str, body=None, token: str | None = None,
         timeout: float = 120.0):
    """每次请求新建连接，保证多线程调用互不共享状态；返回 (status, headers, raw)。"""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        headers: dict[str, str] = {}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        if token:
            headers["Cookie"] = f"{COOKIE}={token}"
            headers["X-Objshard-Token"] = token
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def jcall(port: int, method: str, path: str, body=None, token: str | None = None, timeout=120.0):
    status, _headers, raw = call(port, method, path, body, token, timeout)
    try:
        return status, json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return status, {"_raw": raw[:500].decode("utf-8", "replace")}


def wait_ready(port: int, server_log: Path, timeout_s: float = 45.0) -> None:
    deadline = time.time() + timeout_s
    last = ""
    while time.time() < deadline:
        try:
            status, _h, _raw = call(port, "GET", "/login", timeout=5)
            if status in (200, 302, 404):
                return
            last = f"status={status}"
        except OSError as exc:
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(0.3)
    tail = ""
    try:
        tail = server_log.read_text(errors="replace")[-2000:]
    except OSError:
        pass
    raise RuntimeError(f"Tornado 服务未就绪：{last}\n服务日志尾部：\n{tail}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--stress-workers", type=int, default=8)
    parser.add_argument("--stress-rounds", type=int, default=30)
    args = parser.parse_args()

    port = args.port or free_port()
    data_dir = Path(tempfile.mkdtemp(prefix="obj13_live_"))
    server_log = ROOT / ".obj13_live_server.log"
    py = "/tmp/osvenv/bin/python" if Path("/tmp/osvenv/bin/python").exists() else sys.executable

    env = os.environ.copy()
    env.update({
        "OBJSHARD_DATA": str(data_dir),
        "OBJSHARD_PORT": str(port),
        "LAB_FRONTEND": str(ROOT / "frontend"),
        "PYTHONPATH": str(ROOT / "backend") + os.pathsep + env.get("PYTHONPATH", ""),
        "PYTHONUNBUFFERED": "1",
    })

    rep = Report()
    log_fh = server_log.open("wb")
    proc = subprocess.Popen(
        [py, "-u", "-m", "main"], cwd=str(ROOT / "backend"), env=env,
        stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True,
    )
    token = None
    try:
        wait_ready(port, server_log)
        rep.check("Tornado 真实进程已在 127.0.0.1:%d 就绪（数据目录 %s）" % (port, data_dir), True)

        # 0) 未登录访问守卫接口 -> 401
        st, body = jcall(port, "GET", "/api/rollback/board")
        rep.check("未登录 GET /api/rollback/board -> 401", st == 401, f"status={st} body={str(body)[:120]}")

        # 1) 登录 admin
        st, login = jcall(port, "POST", "/api/login", {"username": "admin", "password": "admin123"})
        token = login.get("token") if isinstance(login, dict) else None
        rep.check("admin 登录 200 并签发 token", st == 200 and bool(token), f"status={st} user={login.get('user') if isinstance(login, dict) else None}")

        # 2) 登录页与三个页面的真实静态挂载 + 关键中文标记
        st, _h, login_html = call(port, "GET", "/login")
        rep.check("GET /login 200 且含登录线索", st == 200 and "admin123".encode() in login_html, f"status={st}")

        anon_status, _h, _raw = call(port, "GET", "/parts.html")
        rep.check("未登录访问 /parts.html 被重定向（302）", anon_status == 302, f"status={anon_status}")

        page_specs = [
            ("/releases.html", "guard-release-list", "出站签发详情 · 票据门闩"),
            ("/parts.html", "guard-queue-list", "分片落盘队列 · 回退门闩"),
            ("/sessions.html", "guard-session-cards", "分片会话卡片 · 试写入口门闩"),
        ]
        for path, container, heading in page_specs:
            st, headers, raw = call(port, "GET", path, token=token)
            text = raw.decode("utf-8", "replace")
            ctype = headers.get("Content-Type", "")
            ok = st == 200 and container in text and heading in text and "/static/js/guard.js" in text
            rep.check(f"{path} 200 且挂载 {container} / {heading}", ok,
                      f"status={st} ctype={ctype} container={container in text} heading={heading in text} guardjs={'/static/js/guard.js' in text}")

        st, h, gj = call(port, "GET", "/static/js/guard.js", token=token)
        gjt = gj.decode("utf-8", "replace")
        rep.check("GET /static/js/guard.js 200 javascript",
                  st == 200 and "javascript" in h.get("Content-Type", "") and "OSGuard" in gjt,
                  f"status={st} ctype={h.get('Content-Type')}")
        for needle in ("已出站禁止回退", "出站票仍在有效期内", "正式作废注销",
                       "十六进制字节流试写入口", "/api/rollback/trial-write",
                       "st.ticket_valid", "trial_writable", 'data-guard-act="trial"'):
            rep.check(f"guard.js 含门闩口径：{needle}", needle in gjt)

        st, _h, css = call(port, "GET", "/static/css/objshard.css", token=token)
        csst = css.decode("utf-8", "replace")
        rep.check("objshard.css 含锁定样式 .trial-entry.locked / .guard-banner.locked",
                  st == 200 and ".trial-entry.locked" in csst and ".guard-banner.locked" in csst, f"status={st}")

        # 3) 签发有效票 OPEN-1（种子链），规范页态必须 locked
        st, issue = jcall(port, "POST", "/api/rollback/issue", {"ref": "OPEN-1", "valid_days": 30}, token)
        rep.check("POST /api/rollback/issue 签发 OPEN-1 30 天 -> 200", st == 200, f"status={st} {str(issue)[:160]}")

        st, board = jcall(port, "GET", "/api/rollback/board", token=token)
        states = board.get("states", []) if isinstance(board, dict) else []
        opn = next((s for s in states if (s.get("identity") or {}).get("ticket") == "OPEN-1"), None)
        rep.check("board 含 OPEN-1 规范态", st == 200 and opn is not None, f"states={[ (s.get('identity') or {}).get('ticket') for s in states ]}")
        if opn:
            rep.check("有效票：ticket_valid=True / trial_writable=False / entry_mode=locked",
                      opn.get("ticket_valid") is True and opn.get("trial_writable") is False
                      and opn.get("entry_mode") == "locked",
                      f"tv={opn.get('ticket_valid')} tw={opn.get('trial_writable')} mode={opn.get('entry_mode')}")
            rep.check("三表面口径一致 reject_rollback=True / trial_entry=closed",
                      opn.get("surfaces", {}).get("releases", {}).get("reject_rollback") is True
                      and opn.get("surfaces", {}).get("parts", {}).get("reject_rollback") is True
                      and opn.get("surfaces", {}).get("sessions", {}).get("reject_rollback") is True
                      and opn.get("surfaces", {}).get("sessions", {}).get("trial_entry") == "closed",
                      str(opn.get("surfaces")))
            rep.check("说明文案挂出“禁止退回试分片”", "禁止退回试分片" in str(opn.get("notice", "")), str(opn.get("notice"))[:80])

        # 4) 单口硬拦：真实 HTTP 409 + 错误码 + 状态体
        st, blocked = jcall(port, "POST", "/api/rollback/back",
                            {"ref": "OPEN-1", "source": "releases", "reason": "live-e2e 甲"}, token)
        rep.check("有效票 POST /api/rollback/back -> 409 且错误码正确",
                  st == 409 and blocked.get("code") == "TICKET_ACTIVE_ROLLBACK_FORBIDDEN"
                  and (blocked.get("state") or {}).get("ticket_valid") is True,
                  f"status={st} code={blocked.get('code')}")

        # 5) 真实 HTTP 并发争用：12 线程屏障抢同一张票（两个别名口）
        workers = 12
        barrier = threading.Barrier(workers)
        race_statuses: list[int] = []
        race_errors: list[str] = []
        rlock = threading.Lock()

        def race_worker(i: int) -> None:
            barrier.wait()
            path = "/api/rollback/back" if i % 2 == 0 else "/api/rollback/back-to-trial"
            source = "releases" if i % 2 == 0 else "parts"
            try:
                s, _b = jcall(port, "POST", path, {"ref": "OPEN-1", "source": source}, token, timeout=120)
                with rlock:
                    race_statuses.append(s)
            except Exception as exc:  # noqa: BLE001
                with rlock:
                    race_errors.append(f"{type(exc).__name__}: {exc}")

        t0 = time.time()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(race_worker, range(workers)))
        rep.check(f"HTTP 争用 {workers} 路全部 409 且无连接异常（{time.time()-t0:.1f}s）",
                  len(race_statuses) == workers and all(s == 409 for s in race_statuses) and not race_errors,
                  f"statuses={sorted(race_statuses)} errors={race_errors[:3]}")

        # 6) 热修切换压测（真实 HTTP）：8×30=240 次回退 + 高频策略热修线程
        modes = ["ticket_locked", "shadow", "legacy_reset"]
        stop = threading.Event()
        switches = {"n": 0}
        switch_errors: list[str] = []
        slock = threading.Lock()

        def switcher() -> None:
            i = 0
            while not stop.is_set():
                try:
                    s, b = jcall(port, "POST", "/api/rollback/strategy", {"strategy": modes[i % 3]}, token, timeout=120)
                    if s != 200:
                        with slock:
                            switch_errors.append(f"status={s} {str(b)[:120]}")
                    else:
                        with slock:
                            switches["n"] += 1
                except Exception as exc:  # noqa: BLE001
                    with slock:
                        switch_errors.append(f"{type(exc).__name__}: {exc}")
                i += 1
                stop.wait(0.002)

        sth = threading.Thread(target=switcher, name="live-hot-switch", daemon=True)
        sth.start()
        hit_statuses: list[int] = []
        hit_errors: list[str] = []
        hlock = threading.Lock()

        def hammer(i: int) -> None:
            for r in range(args.stress_rounds):
                source = ("releases", "parts", "sessions")[(i + r) % 3]
                try:
                    s, _b = jcall(port, "POST", "/api/rollback/back",
                                  {"ref": "OPEN-1", "source": source}, token, timeout=120)
                    with hlock:
                        hit_statuses.append(s)
                except Exception as exc:  # noqa: BLE001
                    with hlock:
                        hit_errors.append(f"{type(exc).__name__}: {exc}")

        t0 = time.time()
        with ThreadPoolExecutor(max_workers=args.stress_workers) as pool:
            list(pool.map(hammer, range(args.stress_workers)))
        stop.set()
        sth.join(timeout=10)
        total = args.stress_workers * args.stress_rounds
        rep.check(f"HTTP 热修压测 {total} 次回退全部 409（零放行/零 5xx/零连接异常，{time.time()-t0:.1f}s）",
                  len(hit_statuses) == total and all(s == 409 for s in hit_statuses) and not hit_errors,
                  f"n={len(hit_statuses)} 非409={[s for s in hit_statuses if s != 409][:5]} errors={hit_errors[:3]}")
        rep.check("HTTP 热修线程持续切换且零异常（>10 次）", switches["n"] > 10 and not switch_errors,
                  f"switches={switches['n']} errors={switch_errors[:3]}")

        # 7) 锁定态对账：账实对齐、拦截留痕数对得上、无非法成功/影子冒充
        st, rec = jcall(port, "GET", "/api/rollback/reconcile", token=token)
        rr = rec.get("rollback_records", {}) if isinstance(rec, dict) else {}
        tr = rec.get("trial_records", {}) if isinstance(rec, dict) else {}
        expected_blocked = 1 + workers + total  # 单口 + 争用 + 压测
        rep.check("锁定态 reconcile 200 且 ok=true / integrity_check=ok",
                  st == 200 and rec.get("ok") is True and rec.get("integrity_check") == "ok",
                  f"status={st} ok={rec.get('ok')} integrity={rec.get('integrity_check')} violations={[v.get('code') for v in rec.get('violations', [])]}")
        rep.check(f"拦截台账数恰为 {expected_blocked}（每条拦截均留痕）",
                  st == 200 and int(rr.get("blocked", -1)) == expected_blocked, f"blocked={rr.get('blocked')} expected={expected_blocked}")
        rep.check("有效票下非法成功回退 = 0",
                  st == 200 and int(rr.get("illegal_success_under_valid_ticket", -1)) == 0, str(rr))
        rep.check("影子记录冒充现行 = 0",
                  st == 200 and int(tr.get("mis_current", -1)) == 0, str(tr))

        # 8) 正式作废注销 -> 三页放开
        st, voided = jcall(port, "POST", "/api/rollback/void",
                           {"ref": "OPEN-1", "reason": "live-e2e 正式作废注销"}, token)
        vst = voided.get("state", {}) if isinstance(voided, dict) else {}
        rep.check("POST /api/rollback/void -> 200 且票失效/入口放开",
                  st == 200 and vst.get("ticket_valid") is False and vst.get("trial_writable") is True,
                  f"status={st} tv={vst.get('ticket_valid')} tw={vst.get('trial_writable')}")

        # 9) 作废后回退成功，跨表一致
        st, rb = jcall(port, "POST", "/api/rollback/back", {"ref": "OPEN-1", "source": "parts"}, token)
        rep.check("作废后 POST /api/rollback/back -> 200 生成 RB 台账",
                  st == 200 and rb.get("ok") is True and str(rb.get("rollback_no", "")).startswith("RB-"),
                  f"status={st} rb_no={rb.get('rollback_no')}")
        after = rb.get("state", {})
        ident = after.get("identity", {})
        rep.check("回退后会话边=试分片、两片落盘边均=试分片（单状态真值）",
                  ident.get("session_status") == "试分片" and ident.get("part_statuses") == {"试分片": 2},
                  f"session={ident.get('session_status')} parts={ident.get('part_statuses')}")

        # 10) 会话卡片十六进制试写：只进影子台账，不叠正式键
        st, tw = jcall(port, "POST", "/api/rollback/trial-write",
                       {"ref": "SES-OK", "hex": "6162636465663738", "part_number": 9}, token)
        trial = tw.get("trial", {}) if isinstance(tw, dict) else {}
        rep.check("试写 -> 200 且 is_current=0 / overlay_formal_key=False",
                  st == 200 and trial.get("is_current") == 0 and tw.get("overlay_formal_key") is False,
                  f"status={st} trial={trial} overlay={tw.get('overlay_formal_key')}")

        # 11) 终态对账仍然对齐
        st, rec2 = jcall(port, "GET", "/api/rollback/reconcile", token=token)
        rep.check("放开+回退+影子试写后 reconcile 200 且 ok=true、mis_current=0",
                  st == 200 and rec2.get("ok") is True
                  and int((rec2.get("trial_records") or {}).get("mis_current", -1)) == 0,
                  f"status={st} ok={rec2.get('ok')} violations={[v.get('code') for v in rec2.get('violations', [])]}")

        return rep.summary()
    except Exception as exc:  # noqa: BLE001
        rep.check("E2E 驱动自身异常", False, f"{type(exc).__name__}: {exc}")
        try:
            print("\n----- 服务日志尾部 -----\n" + server_log.read_text(errors="replace")[-3000:], flush=True)
        except OSError:
            pass
        return 1
    finally:
        try:
            os.killpg(proc.pid, 15)
            proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            try:
                os.killpg(proc.pid, 9)
            except Exception:  # noqa: BLE001
                pass
        log_fh.close()
        print(f"\n服务日志：{server_log}；临时数据目录：{data_dir}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
