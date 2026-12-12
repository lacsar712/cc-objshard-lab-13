# -*- coding: utf-8 -*-
from __future__ import annotations

# objshard-13：新增“试分片”逆向回退标记与票据作废/注销标记。
_BASE_STATUSES = ['草稿', '进行中', '待核', '已核对', '待合并', '已合并', '已过期', '已中止', '缺口', '摘要不符', '尺寸越界', '已完成', '已签发', '待出站', '策略生效', '观察中']
_EXTRA_STATUSES = ['试分片', '已作废', '已注销', '作废', '注销']
_ALLOWED_LIST = _BASE_STATUSES + _EXTRA_STATUSES
ALLOWED = {table: list(_ALLOWED_LIST) for table in ['bucket_book', 'shard_session', 'shard_part', 'etag_chain', 'merge_complete', 'lifecycle_policy', 'outbound_sign']}

# 票据主行专属状态语义。
TRIAL_STATUS = '试分片'
TICKET_VALID_STATUSES = ('已签发', '有效')
TICKET_VOID_STATUSES = ('已作废', '已注销', '作废', '注销')
TICKET_EXPIRED_STATUSES = ('已过期',)


def validate_status(table: str, status: str) -> None:
    allowed = ALLOWED.get(table)
    if allowed is None:
        return
    if status not in allowed:
        raise ValueError(f"状态不允许: {status}")


def transition_note(table: str, old: str, new: str) -> str:
    return f"{table} {old} -> {new}"


def policy_bundle() -> dict:
    return {
        "product": "cc-objshard-lab",
        "title": "对象分片上传与完整性链",
        "chain": "桶册登记 → 分片会话 → 分片落盘 → ETag链核验 → 合并完成 → 生命周期策略 → 出站签发",
        "tables": list(ALLOWED.keys()),
        "port": 15300,
    }
