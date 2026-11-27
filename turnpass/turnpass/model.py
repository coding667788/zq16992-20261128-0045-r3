# -*- coding: utf-8 -*-
"""turnpass 领域模型：票据、回执、闸口、审计事件的数据形状与校验。

所有时间都是模拟整数时钟，单位由演练自行约定；工具从不读取系统时钟。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from . import canon

__all__ = [
    "TurnpassError",
    "OPS",
    "TICKET_STATES",
    "RESULTS",
    "envelope_id",
    "validate_ticket_payload",
    "validate_gate",
    "GateSpec",
    "ScanRecord",
    "BackendEvent",
    "AuditCase",
    "make_receipt_id",
    "TICKET_FIELDS",
]

OPS = ("issue", "reschedule", "revoke", "redeem")
TICKET_STATES = ("ACTIVE", "SUPERSEDED", "REVOKED", "REDEEMED")
RESULTS = ("ACCEPTED", "REJECTED")

TICKET_FIELDS = (
    "ticket_id",
    "generation",
    "session",
    "purpose",
    "seq",
    "window_start",
    "window_end",
    "issued_at",
    "replaces",
    "holder_id",
)


class TurnpassError(Exception):
    """带稳定错误码的业务异常，CLI 以 JSON 错误对象输出。"""

    def __init__(self, code: str, message: str, *, conflict: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        # 同请求异内容时，附带历史回执指纹，便于调用方核对
        self.conflict = conflict


def envelope_id(envelope: dict) -> str:
    """信封的稳定标识：对完整规范信封（含 sig）取 SHA-256。

    改期链中的 ``replaces`` 与账本外键都使用该标识；任何字节改动
    都会得到不同的 ID。
    """
    digest = hashlib.sha256(canon.dump_bytes(envelope)).hexdigest()
    return f"env:{digest}"


def make_receipt_id(request_id: str, op: str) -> str:
    raw = canon.dump_bytes({"op": op, "request_id": request_id})
    return "rcpt:" + hashlib.sha256(raw).hexdigest()


def _require_str(obj: dict, key: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val:
        raise TurnpassError("BAD_PAYLOAD", f"字段 {key} 必须是非空字符串")
    return val


def _require_int(obj: dict, key: str) -> int:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise TurnpassError("BAD_PAYLOAD", f"字段 {key} 必须是整数")
    return val


def validate_ticket_payload(payload: Any) -> dict:
    """校验票据业务字段并返回原对象；字段齐全且语义合法才可签名/入账。"""
    if not isinstance(payload, dict):
        raise TurnpassError("BAD_PAYLOAD", "票据 payload 必须是对象")
    missing = [k for k in TICKET_FIELDS if k not in payload]
    if missing:
        raise TurnpassError("BAD_PAYLOAD", f"票据缺少字段: {', '.join(sorted(missing))}")
    extra = [k for k in payload if k not in TICKET_FIELDS]
    if extra:
        raise TurnpassError("BAD_PAYLOAD", f"票据出现未定义字段: {', '.join(sorted(extra))}")

    ticket_id = _require_str(payload, "ticket_id")
    session = _require_str(payload, "session")
    purpose = _require_str(payload, "purpose")
    holder_id = _require_str(payload, "holder_id")
    generation = _require_int(payload, "generation")
    seq = _require_int(payload, "seq")
    window_start = _require_int(payload, "window_start")
    window_end = _require_int(payload, "window_end")
    issued_at = _require_int(payload, "issued_at")
    replaces = payload["replaces"]
    if replaces is not None and not isinstance(replaces, str):
        raise TurnpassError("BAD_PAYLOAD", "replaces 必须是字符串或 null")

    if generation < 1:
        raise TurnpassError("BAD_PAYLOAD", "generation 必须 >= 1")
    if seq < 0:
        raise TurnpassError("BAD_PAYLOAD", "seq 必须 >= 0（票序）")
    if window_end < window_start:
        raise TurnpassError("BAD_PAYLOAD", "window_end 不得早于 window_start")
    if issued_at > window_start:
        raise TurnpassError("BAD_PAYLOAD", "票据不得在窗口开启之后才签发")
    if generation == 1 and replaces is not None:
        raise TurnpassError("BAD_PAYLOAD", "初代票据的 replaces 必须为 null")
    if generation > 1 and not replaces:
        raise TurnpassError("BAD_PAYLOAD", "改期票据（generation>1）必须用 replaces 引用前版")
    # 引用即使用，避免静态检查认为变量无用
    _ = (ticket_id, session, purpose, holder_id)
    return payload


def validate_gate(gate: Any) -> dict:
    if not isinstance(gate, dict):
        raise TurnpassError("BAD_PAYLOAD", "闸口定义必须是对象")
    gate_id = gate.get("gate_id")
    lo = gate.get("offset_lo")
    hi = gate.get("offset_hi")
    sessions = gate.get("sessions")
    if not isinstance(gate_id, str) or not gate_id:
        raise TurnpassError("BAD_PAYLOAD", "gate_id 必须是非空字符串")
    if isinstance(lo, bool) or not isinstance(lo, int):
        raise TurnpassError("BAD_PAYLOAD", "offset_lo 必须是整数")
    if isinstance(hi, bool) or not isinstance(hi, int):
        raise TurnpassError("BAD_PAYLOAD", "offset_hi 必须是整数")
    if hi < lo:
        raise TurnpassError("BAD_PAYLOAD", "offset_hi 不得小于 offset_lo")
    if not isinstance(sessions, list) or not sessions or not all(
        isinstance(s, str) and s for s in sessions
    ):
        raise TurnpassError("BAD_PAYLOAD", "sessions 必须是非空字符串数组")
    if len(set(sessions)) != len(sessions):
        raise TurnpassError("BAD_PAYLOAD", "sessions 存在重复场次")
    return gate


# ---------------------------------------------------------------------------
# 审计侧数据结构
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateSpec:
    """一台闸口：整数偏移区间 [offset_lo, offset_hi] 与允许的场次。"""

    gate_id: str
    offset_lo: int
    offset_hi: int
    sessions: frozenset[str]


@dataclass(frozen=True)
class ScanRecord:
    """一次现场扫描投递。

    observed_at 是闸口本地时钟读数；真实时间由解释中的偏移决定：
    ``true_time = observed_at - offset``。commit_seq 是后台收到的
    提交序号（乱序投递时与现场先后无关）。
    """

    record_id: str
    gate_id: str
    observed_at: int
    envelope_id: str
    commit_seq: int
    commit_at: int


@dataclass(frozen=True)
class BackendEvent:
    """后台精确时间事件（签发/改期/作废），时间戳无偏移。"""

    event_id: str
    kind: str  # issue | reschedule | revoke
    at: int
    envelope_id: str
    commit_seq: int
    replaces: str | None = None
    ticket_id: str | None = None


@dataclass
class AuditCase:
    """audit CASE 的完整输入。

    tickets 以 envelope_id 为键，值是已验签的票据信封；
    candidate 是候选兑付记录的 record_id。
    """

    gates: dict[str, GateSpec]
    tickets: dict[str, dict]
    scans: list[ScanRecord]
    events: list[BackendEvent]
    candidate: str
    extras: dict[str, Any] = field(default_factory=dict)
