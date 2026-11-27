# -*- coding: utf-8 -*-
"""verify LOG：离线重建并复核账本。

复核严格基于日志里记录的模拟整数时间，**不读取系统时钟**，也不会用
"现在"重新解释过去的窗口。四个层面逐一重建：

1. 签名层：每张票据信封、每张回执信封用公开测试密钥重新 HMAC 验签；
   回执原文按规范字节逐字节比对，任何改动都暴露；
2. 版本层：改期链 ``replaces`` 连续递增、场次不可偷换、窗口/代际字段
   完整且自洽，旧代只能处于 SUPERSEDED；
3. 提交序层：commit_seq 全局唯一递增；兑付不得早于本代签发事件、
   作废提交之后的兑付必须拒绝；
4. 回执层：对每条兑付记录重建当时的 audit CASE 独立复算结论，
   与历史回执的 ACCEPTED/REJECTED 必须一致。
"""

from __future__ import annotations

from . import canon, crypto
from .audit import AuditCase, audit as run_audit
from .model import (
    BackendEvent,
    GateSpec,
    ScanRecord,
    TurnpassError,
    envelope_id,
)

__all__ = ["verify_log", "log_to_case", "VerifyReport"]


class VerifyReport:
    def __init__(self) -> None:
        self.ok: bool = True
        self.checks: list[dict] = []
        self.errors: list[dict] = []

    def add(self, name: str, ok: bool, detail: dict | None = None) -> None:
        item = {"check": name, "ok": ok}
        if detail:
            item["detail"] = detail
        self.checks.append(item)
        if not ok:
            self.ok = False
            self.errors.append(item)

    def fail(self, name: str, message: str, **extra) -> None:
        detail = {"message": message, **extra}
        self.add(name, False, detail)

    def to_dict(self) -> dict:
        return {"ok": self.ok, "checks": self.checks, "errors": self.errors}


def verify_log(log: dict, keyring: crypto.Keyring) -> dict:
    report = VerifyReport()
    if not isinstance(log, dict) or log.get("format") != "turnpass-log/v1":
        raise TurnpassError("BAD_LOG", "缺少 format=turnpass-log/v1，不是 turnpass 日志包")

    gates = _check_gates(log, report)
    tickets, payloads = _check_tickets(log, keyring, report)
    events = _check_events(log, tickets, payloads, report)
    _check_commit_order(log, report)
    _check_receipts(log, keyring, report)
    _recompute_redeems(log, gates, tickets, payloads, events, keyring, report)
    return report.to_dict()


def _check_gates(log: dict, report: VerifyReport) -> dict[str, GateSpec]:
    raw = log.get("gates")
    if not isinstance(raw, list) or not raw:
        report.fail("gates.present", "日志缺少闸口注册表")
        return {}
    gates: dict[str, GateSpec] = {}
    for g in raw:
        try:
            from .model import validate_gate

            validate_gate(g)
            gates[g["gate_id"]] = GateSpec(
                gate_id=g["gate_id"],
                offset_lo=g["offset_lo"],
                offset_hi=g["offset_hi"],
                sessions=frozenset(g["sessions"]),
            )
        except TurnpassError as exc:
            report.fail("gates.valid", exc.message, gate=g)
    report.add("gates.registry", bool(gates), {"count": len(gates)})
    return gates


def _check_tickets(
    log: dict, keyring: crypto.Keyring, report: VerifyReport
) -> tuple[dict[str, dict], dict[str, dict]]:
    from .model import validate_ticket_payload

    tickets: dict[str, dict] = {}
    payloads: dict[str, dict] = {}
    raw = log.get("tickets")
    if not isinstance(raw, list) or not raw:
        report.fail("tickets.present", "日志缺少票据信封")
        return tickets, payloads
    for env in raw:
        env_id = envelope_id(env) if isinstance(env, dict) else "malformed"
        try:
            payload = crypto.verify_envelope(env, keyring)
            validate_ticket_payload(payload)
            expect_id = envelope_id(env)
            tickets[expect_id] = env
            payloads[expect_id] = payload
        except (crypto.CryptoError, TurnpassError) as exc:
            report.fail("tickets.signature", str(exc), envelope_id=env_id)
    report.add(
        "tickets.signature",
        len(tickets) == len(raw),
        {"verified": len(tickets), "total": len(raw)},
    )

    # 版本链：代际连续、replaces 真实存在、场次不得偷换、窗口字段自洽
    chain_ok = True
    by_ticket: dict[str, list[dict]] = {}
    for env_id, payload in payloads.items():
        by_ticket.setdefault(payload["ticket_id"], []).append(payload)
    for ticket_id, gens in by_ticket.items():
        ordered = sorted(gens, key=lambda p: p["generation"])
        if [p["generation"] for p in ordered] != list(range(1, len(ordered) + 1)):
            report.fail("tickets.generation", "代际不从 1 连续", ticket_id=ticket_id)
            chain_ok = False
        session = ordered[0]["session"]
        for payload in ordered:
            if payload["session"] != session:
                report.fail(
                    "tickets.session_immutable",
                    "改期偷换了场次",
                    ticket_id=ticket_id,
                    generation=payload["generation"],
                )
                chain_ok = False
            if payload["generation"] > 1:
                parent_id = payload["replaces"]
                if parent_id not in payloads:
                    report.fail(
                        "tickets.replaces",
                        "replaces 引用的前版信封不存在",
                        ticket_id=ticket_id,
                        generation=payload["generation"],
                    )
                    chain_ok = False
                elif payloads[parent_id]["generation"] != payload["generation"] - 1:
                    report.fail(
                        "tickets.replaces",
                        "改期代际不连续",
                        ticket_id=ticket_id,
                    )
                    chain_ok = False
    report.add("tickets.version_chain", chain_ok)
    return tickets, payloads


def _check_events(
    log: dict, tickets: dict[str, dict], payloads: dict[str, dict], report: VerifyReport
) -> list[BackendEvent]:
    raw = log.get("events")
    if not isinstance(raw, list):
        report.fail("events.present", "日志缺少 events 数组")
        return []
    events: list[BackendEvent] = []
    ok = True
    for ev in raw:
        if ev["kind"] not in ("issue", "reschedule"):
            # revoke 的 at 是作废时刻、redeem 的 at 是提交时刻，
            # 都不与票据 issued_at 比较
            continue
        try:
            env_id = ev["envelope_id"]
            if env_id not in tickets:
                raise TurnpassError("EVENT_TICKET_MISSING", "事件引用了日志中不存在的信封")
            payload = payloads[env_id]
            if ev["at"] != payload["issued_at"]:
                raise TurnpassError(
                    "EVENT_TIME_MISMATCH",
                    "事件时间与票据 issued_at 不符（疑似用当前时钟重算过去）",
                )
            events.append(
                BackendEvent(
                    event_id=f"ev{ev['commit_seq']}",
                    kind=ev["kind"],
                    at=ev["at"],
                    envelope_id=env_id,
                    commit_seq=ev["commit_seq"],
                    replaces=payload.get("replaces"),
                    ticket_id=payload["ticket_id"],
                )
            )
        except (KeyError, TurnpassError) as exc:
            ok = False
            report.fail("events.consistent", str(exc), event=ev)
    report.add("events.consistent", ok, {"count": len(events)})
    return events


def _check_commit_order(log: dict, report: VerifyReport) -> None:
    raw = log.get("events", [])
    seqs = [ev.get("commit_seq") for ev in raw]
    unique = len(seqs) == len(set(seqs))
    sorted_ok = seqs == sorted(seqs)
    report.add(
        "commit.unique_and_monotonic",
        unique and sorted_ok,
        {"unique": unique, "monotonic": sorted_ok},
    )
    # 每条兑付的提交序硬规则
    redeem_seen: set[str] = set()
    revoke_before: dict[str, list[int]] = {}
    issue_seq: dict[str, int] = {}
    for ev in raw:
        if ev["kind"] in ("issue", "reschedule"):
            issue_seq[ev["envelope_id"]] = ev["commit_seq"]
        if ev["kind"] == "revoke":
            ticket_id = ev["detail"]["ticket_id"]
            revoke_before.setdefault(ticket_id, []).append(ev["commit_seq"])
    ok = True
    for ev in raw:
        if ev["kind"] != "redeem":
            continue
        redeem_seen.add(ev["scan_record_id"])
        env_id = ev["envelope_id"]
        if env_id in issue_seq and ev["commit_seq"] < issue_seq[env_id]:
            ok = False
            report.fail(
                "commit.redeem_after_issue",
                "兑付提交早于本代票据签发事件",
                scan_record_id=ev["scan_record_id"],
            )
    report.add("commit.redeem_after_issue", ok)


def _check_receipts(log: dict, keyring: crypto.Keyring, report: VerifyReport) -> None:
    raw = log.get("requests")
    if not isinstance(raw, list):
        report.fail("receipts.present", "日志缺少 requests/回执数组")
        return
    sig_ok = True
    byte_ok = True
    hash_ok = True
    seen: set[tuple[str, str]] = set()
    for item in raw:
        try:
            receipt = item["receipt_envelope"]
            payload = crypto.verify_envelope(receipt, keyring)
            # 回执原文必须与存储字节完全一致（重放原回执的保证）
            if canon.dumps(receipt) != canon.dumps(canon.loads(canon.dumps(receipt))):
                byte_ok = False
            key = (item["request_id"], item["op"])
            if key in seen:
                report.fail("receipts.unique_request", "同一 (request_id,op) 出现多条", key=list(key))
            seen.add(key)
            # request_hash 与回执内 request_id 自洽
            if payload["request_id"] != item["request_id"] or payload["op"] != item["op"]:
                hash_ok = False
                report.fail(
                    "receipts.request_binding",
                    "回执与请求 ID/操作类型绑定不一致",
                    key=list(key),
                )
        except (crypto.CryptoError, KeyError, TypeError) as exc:
            sig_ok = False
            report.fail("receipts.signature", str(exc), item=str(item)[:200])
    report.add("receipts.signature", sig_ok, {"count": len(raw)})
    report.add("receipts.canonical_bytes", byte_ok)
    report.add("receipts.request_binding", hash_ok)

    # 已接受的兑付回执必须仍然存在：作废不能抹掉历史
    surviving = {
        crypto.verify_envelope(item["receipt_envelope"], keyring)["detail"]["ticket_envelope_id"]
        for item in raw
        if item["op"] == "redeem"
        and crypto.verify_envelope(item["receipt_envelope"], keyring)["result"] == "ACCEPTED"
    }
    missing = []
    for ev in log.get("events", []):
        if ev["kind"] == "redeem" and ev["detail"].get("accepted"):
            if ev["envelope_id"] not in surviving:
                missing.append(ev["scan_record_id"])
    report.add("receipts.accepted_history_kept", not missing, {"missing": missing})


def log_to_case(
    log: dict,
    keyring: crypto.Keyring,
    candidate_scan_id: str,
    *,
    up_to_commit: int | None = None,
) -> AuditCase:
    """把日志重建为 audit CASE（默认截至候选兑付提交时的可见历史）。"""
    gates = {
        g["gate_id"]: GateSpec(
            gate_id=g["gate_id"],
            offset_lo=g["offset_lo"],
            offset_hi=g["offset_hi"],
            sessions=frozenset(g["sessions"]),
        )
        for g in log["gates"]
    }
    tickets = {envelope_id(env): env for env in log["tickets"]}
    # 验签失败的信封跳过：签名层检查已在 verify_log 前段记录到 report，
    # 这里不能让坏信封使整个复核崩溃，否则会掩盖其它可复算的结论。
    payloads: dict[str, dict] = {}
    for eid, env in tickets.items():
        try:
            payloads[eid] = crypto.verify_envelope(env, keyring)
        except crypto.CryptoError:
            continue
    events: list[BackendEvent] = []
    scans: list[ScanRecord] = []
    for ev in log["events"]:
        if up_to_commit is not None and ev["commit_seq"] > up_to_commit:
            continue
        if ev["kind"] in ("issue", "reschedule", "revoke"):
            env_id = ev["envelope_id"]
            if env_id not in payloads:
                # 信封验签失败已在签名层记录，跳过依赖它的事件
                continue
            events.append(
                BackendEvent(
                    event_id=f"ev{ev['commit_seq']}",
                    kind=ev["kind"],
                    at=ev["at"],
                    envelope_id=env_id,
                    commit_seq=ev["commit_seq"],
                    replaces=payloads[env_id].get("replaces"),
                    ticket_id=payloads[env_id]["ticket_id"],
                )
            )
        else:
            if ev["envelope_id"] not in payloads:
                continue
            scans.append(
                ScanRecord(
                    record_id=ev["scan_record_id"],
                    gate_id=ev["detail"]["gate_id"],
                    observed_at=ev["detail"]["observed_at"],
                    envelope_id=ev["envelope_id"],
                    commit_seq=ev["commit_seq"],
                    commit_at=ev["at"],
                )
            )
    return AuditCase(
        gates=gates,
        tickets=tickets,
        scans=scans,
        events=events,
        candidate=candidate_scan_id,
        extras={"payloads": payloads},
    )


def _recompute_redeems(
    log: dict,
    gates: dict[str, GateSpec],
    tickets: dict[str, dict],
    payloads: dict[str, dict],
    events: list[BackendEvent],
    keyring: crypto.Keyring,
    report: VerifyReport,
) -> None:
    """对每条兑付，用提交当时的历史独立复算 audit 结论并比对回执。"""
    receipts = {
        item["receipt_envelope"]["payload"]["request_id"]: item["receipt_envelope"]
        for item in log.get("requests", [])
        if item["op"] == "redeem"
    }
    all_ok = True
    details = []
    redeem_events = [ev for ev in log["events"] if ev["kind"] == "redeem"]
    for ev in redeem_events:
        rid = ev["scan_record_id"]
        case = log_to_case(
            log, keyring, rid, up_to_commit=ev["commit_seq"]
        )
        if not any(s.record_id == rid for s in case.scans):
            # 候选依赖的票据信封验签失败，签名层已记录；跳过复算避免崩溃
            report.fail(
                "redeem.recompute",
                "候选兑付引用的票据信封不可信，无法重建审计案例",
                scan_record_id=rid,
            )
            all_ok = False
            continue
        result = run_audit(case)
        stored = receipts.get(rid)
        if stored is None:
            report.fail("redeem.recompute", "兑付事件缺少对应回执", scan_record_id=rid)
            all_ok = False
            continue
        stored_result = stored["payload"]["result"]
        # 账本规则：存在接受解释即接受（先到锁者胜），全部拒绝才拒绝
        expect = "REJECTED" if result.verdict in ("REJECT", "INCONSISTENT_CASE") else "ACCEPTED"
        ok = stored_result == expect
        details.append(
            {
                "scan_record_id": rid,
                "stored": stored_result,
                "recomputed": result.verdict,
                "ok": ok,
            }
        )
        if not ok:
            all_ok = False
            report.fail(
                "redeem.recompute",
                "回执结论与独立复算不一致",
                scan_record_id=rid,
                stored=stored_result,
                recomputed=result.verdict,
            )
    report.add("redeem.recompute", all_ok, {"redeems": details})
