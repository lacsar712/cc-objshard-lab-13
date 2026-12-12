# -*- coding: utf-8 -*-
"""Framework-agnostic handlers for the object shard lab."""
from __future__ import annotations

import json
from importlib import import_module
from pathlib import Path
import os

from auth import ensure_users, login, user_of
from db import ensure_db
from seed import seed_data
from session_util import COOKIE, current_user, require_login, require_write
from services.policy import policy_bundle

FRONTEND = Path(os.environ.get("LAB_FRONTEND") or str(Path(__file__).resolve().parents[1] / "frontend"))


def boot() -> None:
    ensure_users()
    ensure_db()
    from db import migrate

    migrate()
    seed_data()


def json_bytes(data, status: int = 200):
    return status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"


def html_bytes(name: str):
    path = FRONTEND / name
    if not path.is_file():
        return 404, "页面不存在".encode("utf-8"), "text/plain; charset=utf-8"
    return 200, path.read_text(encoding="utf-8").encode("utf-8"), "text/html; charset=utf-8"


def static_bytes(rel: str):
    base = FRONTEND.resolve()
    fp = (FRONTEND / rel).resolve()
    if not fp.is_relative_to(base) or not fp.is_file():
        return 404, b"not found", "text/plain"
    ctype = "application/octet-stream"
    if fp.suffix == ".css":
        ctype = "text/css; charset=utf-8"
    elif fp.suffix == ".js":
        ctype = "application/javascript; charset=utf-8"
    return 200, fp.read_bytes(), ctype


def _finish(triple, cookie=None, clear=None, redir=None):
    status, payload, ctype = triple
    return status, payload, ctype, cookie, clear, redir


def handle(method: str, path: str, body: dict | None, cookies: dict, headers: dict, path_params: dict | None = None):
    class Req:
        pass

    req = Req()
    req.cookies = cookies or {}
    req.headers = headers or {}
    req.json_body = body or {}
    req.query = {}
    if "?" in path:
        path, qs = path.split("?", 1)
        for part in qs.split("&"):
            if "=" in part:
                key, value = part.split("=", 1)
                req.query[key] = value

    if method == "GET" and path == "/login":
        return _finish(html_bytes("login.html"))
    if method == "GET" and path in ("/", ""):
        if not current_user(req):
            return 302, b"", "text/plain", None, None, "/login"
        from services import FIRST_PAGE

        return _finish(html_bytes(f"{FIRST_PAGE}.html"))
    if method == "GET" and path.endswith(".html"):
        if not current_user(req):
            return 302, b"", "text/plain", None, None, "/login"
        return _finish(html_bytes(path.lstrip("/")))
    if method == "GET" and path.startswith("/static/"):
        return _finish(static_bytes(path[len("/static/") :]))

    if method == "POST" and path == "/api/login":
        token = login(str((body or {}).get("username") or ""), str((body or {}).get("password") or ""))
        if not token:
            return _finish(json_bytes({"error": "用户名或密码错误"}, 401))
        return _finish(json_bytes({"ok": True, "user": user_of(token), "token": token}), (COOKIE, token))
    if method == "POST" and path == "/api/logout":
        return _finish(json_bytes({"ok": True}), clear=COOKIE)
    if method == "GET" and path == "/api/me":
        try:
            user = require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        return _finish(json_bytes({"user": user}))
    if method == "GET" and path == "/api/policy":
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        return _finish(json_bytes(policy_bundle()))

    from services import GATE_MOD

    gate = import_module(f"services.{GATE_MOD}")
    if method == "GET" and path.startswith("/api/gate/snapshot"):
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        return _finish(json_bytes(gate.snapshot(req.query.get("ref") or "")))
    if method == "GET" and path == "/api/gate/triage":
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        return _finish(json_bytes(gate.triage()))
    if method == "GET" and path == "/api/gate/board":
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        return _finish(json_bytes(gate.board()))
    if method == "POST" and path == "/api/gate/probe":
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        return _finish(json_bytes(gate.run_probe(body or {})))

    # ---- objshard-13：出站票据门闩（三切面共用单一判定） ----
    rollback_paths = {
        "/api/rollback/state", "/api/rollback/states", "/api/rollback/board",
        "/api/rollback/reconcile", "/api/rollback/records", "/api/rollback/trials",
        "/api/rollback/strategy",
    }
    rollback_post_paths = {
        "/api/rollback/back", "/api/rollback/back-to-trial", "/api/rollback/return-trial",
        "/api/rollback/void", "/api/rollback/void-ticket",
        "/api/rollback/issue", "/api/rollback/issue-ticket",
        "/api/rollback/trial-write", "/api/sessions/trial-write", "/api/parts/trial-write",
        "/api/shard/rollback", "/api/rollback/strategy",
    }
    if path in rollback_paths or path in rollback_post_paths:
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        from services import outbound_guard as og

        def _guard_fail(exc: Exception):
            if isinstance(exc, og.GuardError):
                payload = {"error": str(exc), "code": exc.code}
                if getattr(exc, "state", None) is not None:
                    payload["state"] = exc.state
                return _finish(json_bytes(payload, exc.http_status))
            return _finish(json_bytes({"error": str(exc)}, 400))

        if method == "GET" and path in rollback_paths:
            try:
                if path == "/api/rollback/state":
                    return _finish(json_bytes({"state": og.state_for_ref(req.query.get("ref") or "")}))
                if path == "/api/rollback/states":
                    return _finish(json_bytes({"items": og.all_states()}))
                if path == "/api/rollback/board":
                    return _finish(json_bytes(og.guard_board()))
                if path == "/api/rollback/reconcile":
                    return _finish(json_bytes(og.reconcile()))
                if path == "/api/rollback/records":
                    return _finish(json_bytes({"items": og.list_records(int(req.query.get("limit") or 100))}))
                if path == "/api/rollback/trials":
                    return _finish(json_bytes({"items": og.list_trial_records(int(req.query.get("limit") or 100))}))
                if path == "/api/rollback/strategy":
                    return _finish(json_bytes(og.get_strategy()))
            except Exception as exc:  # noqa: BLE001
                return _guard_fail(exc)
        if method == "POST" and path in rollback_post_paths:
            try:
                user = require_write(req)
            except PermissionError as exc:
                return _finish(json_bytes({"error": str(exc)}, 403))
            payload = body or {}
            actor = str(user.get("username") or "system")
            try:
                ref = payload.get("ref") or payload.get("session_no") or payload.get("object_key") or payload.get("ticket")
                if path in {"/api/rollback/back", "/api/rollback/back-to-trial", "/api/rollback/return-trial", "/api/shard/rollback"}:
                    source = str(payload.get("source") or ("releases" if path == "/api/shard/rollback" else "api"))
                    result = og.back_to_trial(
                        ref,
                        ticket=payload.get("ticket"),
                        sign_id=payload.get("sign_id"),
                        session_no=payload.get("session_no"),
                        object_key=payload.get("object_key"),
                        source=source,
                        actor=actor,
                        reason=str(payload.get("reason") or ""),
                        strategy=payload.get("strategy"),
                    )
                elif path in {"/api/rollback/void", "/api/rollback/void-ticket"}:
                    result = og.void_ticket(
                        ref, ticket=payload.get("ticket"), sign_id=payload.get("sign_id"),
                        actor=actor, reason=str(payload.get("reason") or "正式作废注销"),
                    )
                elif path in {"/api/rollback/issue", "/api/rollback/issue-ticket"}:
                    result = og.issue_ticket(
                        ref, ticket=payload.get("ticket"), sign_id=payload.get("sign_id"), actor=actor,
                        ttl_seconds=payload.get("ttl_seconds"), valid_days=payload.get("valid_days"),
                        expires_at=payload.get("expires_at"),
                    )
                elif path == "/api/rollback/strategy":
                    result = og.set_strategy(str(payload.get("strategy") or payload.get("mode") or ""), actor)
                else:
                    result = og.trial_write(
                        ref, str(payload.get("hex") or payload.get("hex_text") or ""),
                        part_number=payload.get("part_number"), actor=actor, note=str(payload.get("note") or ""),
                    )
                return _finish(json_bytes(result))
            except Exception as exc:  # noqa: BLE001
                return _guard_fail(exc)

    if path.startswith("/api/shard/") and method == "POST":
        try:
            require_login(req)
        except PermissionError:
            return _finish(json_bytes({"error": "未登录"}, 401))
        from services import shard_core

        payload = body or {}
        action = path.rsplit("/", 1)[-1]
        if action == "open":
            result = shard_core.new_upload_id(str(payload.get("bucket") or ""), str(payload.get("object_key") or ""))
        elif action == "accept":
            hx = str(payload.get("hex") or "")
            try:
                data = bytes.fromhex(hx) if hx else b""
            except ValueError:
                result = {"status": "失败", "reason": "分片十六进制无法解析"}
            else:
                declared = payload.get("declared_size")
                result = shard_core.accept_part(
                    payload.get("part_number"),
                    data,
                    is_last=shard_core._as_bool(payload.get("is_last")),
                    declared_size=declared,
                )
        elif action in {"etag", "merge", "probe"}:
            loaded = shard_core.load_parts(payload.get("parts") or [])
            if action == "probe":
                result = shard_core.probe_manifest(payload)
            elif loaded.get("status") != "成功":
                result = loaded
            elif action == "etag":
                result = shard_core.public_dict(
                    shard_core.verify_etag(loaded.get("parts") or [], str(payload.get("expect") or ""))
                )
            else:
                result = shard_core.complete_merge(loaded.get("parts") or [], str(payload.get("expect") or ""))
        elif action == "lifecycle":
            result = shard_core.judge_lifecycle(
                payload.get("abort_days"),
                payload.get("expire_days"),
                payload.get("age_days"),
                payload.get("incomplete"),
                str(payload.get("storage_class") or "标准"),
                payload.get("to_cold_days") or 14,
            )
        else:
            return _finish(json_bytes({"error": "未知分片动作"}, 404))
        return _finish(json_bytes(shard_core.public_dict(result) if isinstance(result, dict) else result))

    from services import API_MAP

    for slug, modname in API_MAP.items():
        base = f"/api/{slug}"
        if path == base and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return _finish(json_bytes({"error": "未登录"}, 401))
            svc = import_module(f"services.{modname}")
            return _finish(json_bytes({"items": svc.list_items()}))
        if path == base + "/summary" and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return _finish(json_bytes({"error": "未登录"}, 401))
            svc = import_module(f"services.{modname}")
            return _finish(json_bytes(svc.summarize()))
        if path == base + "/checks" and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return _finish(json_bytes({"error": "未登录"}, 401))
            svc = import_module(f"services.{modname}")
            return _finish(json_bytes(svc.page_bundle()))
        if path == base and method == "POST":
            try:
                user = require_write(req)
            except PermissionError as exc:
                return _finish(json_bytes({"error": str(exc)}, 403))
            svc = import_module(f"services.{modname}")
            try:
                item = svc.create_item(body or {}, user["username"])
            except Exception as exc:  # noqa: BLE001
                from services import outbound_guard as og

                if isinstance(exc, og.GuardError):
                    payload = {"error": str(exc), "code": exc.code}
                    if getattr(exc, "state", None) is not None:
                        payload["state"] = exc.state
                    return _finish(json_bytes(payload, exc.http_status))
                if isinstance(exc, ValueError):
                    return _finish(json_bytes({"error": str(exc)}, 400))
                raise
            return _finish(json_bytes({"item": item}))
        if path.startswith(base + "/") and path.endswith("/status") and method == "POST":
            try:
                user = require_write(req)
            except PermissionError as exc:
                return _finish(json_bytes({"error": str(exc)}, 403))
            parts = path.strip("/").split("/")
            try:
                item_id = int(parts[2])
            except Exception:
                return _finish(json_bytes({"error": "bad id"}, 400))
            svc = import_module(f"services.{modname}")
            try:
                item = svc.update_status(item_id, str((body or {}).get("status") or ""), user["username"])
            except Exception as exc:  # noqa: BLE001
                from services import outbound_guard as og

                if isinstance(exc, og.GuardError):
                    payload = {"error": str(exc), "code": exc.code}
                    if getattr(exc, "state", None) is not None:
                        payload["state"] = exc.state
                    return _finish(json_bytes(payload, exc.http_status))
                if isinstance(exc, ValueError):
                    return _finish(json_bytes({"error": str(exc)}, 400))
                raise
            return _finish(json_bytes({"item": item}))

    return 404, "未找到".encode("utf-8"), "text/plain; charset=utf-8", None, None, None
