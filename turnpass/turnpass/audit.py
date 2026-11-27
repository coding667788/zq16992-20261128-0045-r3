# -*- coding: utf-8 -*-
"""audit CASE：在"所有合法解释"上量化候选兑付的命运。

一个*解释*由以下要素构成，且必须同时成立：

1. 每台闸口选定一个整数偏移 ``o_g ∈ [offset_lo, offset_hi]``，
   全程不变（同一套偏移）；
2. 每次扫描的真实时间 ``t_s = observed_at_s - o_g``；
3. 同闸口两次本地读数的先后与真实时间先后一致（读数相等则真实时间相等）；
4. 提交序硬规则：兑付在票据（该代）签发事件提交之前、或作废已提交之后
   才送达的，任何解释都只能拒绝；
5. 被接受的扫描必须落在票据窗口内、处于该代存活期
   （``issue_at ≤ t < death_at``，death 为改期/作废时刻）；
6. 同一信封至多一次接受：真实时间最早且唯一的有效扫描获胜，
   平局或更晚者拒绝。

判定结果：

* ``ACCEPT`` —— 每个可行解释都接受（拒绝不可实现）；
* ``REJECT`` —— 每个可行解释都拒绝（接受不可实现）；
* ``BOTH``   —— 接受与拒绝各有可实现的解释（两闸口同时扫描的歧义现场）；
* ``INCONSISTENT_CASE`` —— 连基础约束都无解（夹具自相矛盾）。

时间量可达十亿、闸口至多 14 台：全程使用 :mod:`turnpass.dcs` 的整数
差分约束（Floyd-Warshall O(n³)），不做任何逐刻枚举。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import crypto
from .dcs import DiffSystem
from .model import (
    AuditCase,
    BackendEvent,
    GateSpec,
    ScanRecord,
    TurnpassError,
    envelope_id,
    validate_gate,
    validate_ticket_payload,
)

__all__ = [
    "AuditVerdict",
    "AuditResult",
    "audit",
    "parse_case",
    "build_base_system",
    "accept_feasible",
    "reject_feasible",
    "MAX_GATES",
    "MAX_OFFSET_ABS",
]

MAX_GATES = 14
MAX_OFFSET_ABS = 10**9


@dataclass
class AuditVerdict:
    code: str  # ACCEPT | REJECT | BOTH | INCONSISTENT_CASE
    label: str


@dataclass
class AuditResult:
    verdict: str
    accept_feasible: bool
    reject_feasible: bool
    hard_reject: str | None
    forcing_subset: list[str]
    opposite_blocked: str | None
    boundary_conflicts: list[dict]
    accept_witness: list[str] = field(default_factory=list)
    reject_witness: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "accept_feasible": self.accept_feasible,
            "reject_feasible": self.reject_feasible,
            "hard_reject": self.hard_reject,
            "forcing_subset": self.forcing_subset,
            "opposite_blocked": self.opposite_blocked,
            "boundary_conflicts": self.boundary_conflicts,
            "accept_witness": self.accept_witness,
            "reject_witness": self.reject_witness,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# 夹具解析
# ---------------------------------------------------------------------------


def parse_case(doc: Any, keyring: crypto.Keyring | None = None) -> AuditCase:
    """把 CLI/测试传入的 JSON 文档解析为 :class:`AuditCase`。

    提供 keyring 时逐信封验签；票据字段、引用关系、闸口规模一并校验。
    """
    if not isinstance(doc, dict):
        raise TurnpassError("BAD_CASE", "audit 文档必须是 JSON 对象")

    raw_gates = doc.get("gates")
    if not isinstance(raw_gates, list) or not raw_gates:
        raise TurnpassError("BAD_CASE", "gates 必须是非空数组")
    if len(raw_gates) > MAX_GATES:
        raise TurnpassError("BAD_CASE", f"闸口数量超过 {MAX_GATES} 台")
    gates: dict[str, GateSpec] = {}
    for raw in raw_gates:
        g = validate_gate(raw)
        if abs(g["offset_lo"]) > MAX_OFFSET_ABS or abs(g["offset_hi"]) > MAX_OFFSET_ABS:
            raise TurnpassError("BAD_CASE", f"闸口 {g['gate_id']} 偏移绝对值超过 10^9")
        gates[g["gate_id"]] = GateSpec(
            gate_id=g["gate_id"],
            offset_lo=g["offset_lo"],
            offset_hi=g["offset_hi"],
            sessions=frozenset(g["sessions"]),
        )

    raw_tickets = doc.get("tickets")
    if not isinstance(raw_tickets, list) or not raw_tickets:
        raise TurnpassError("BAD_CASE", "tickets 必须是非空数组")
    tickets: dict[str, dict] = {}
    payload_by_env: dict[str, dict] = {}
    for env in raw_tickets:
        if keyring is not None:
            payload = crypto.verify_envelope(env, keyring)
        else:
            payload = env.get("payload") if isinstance(env, dict) else None
        validate_ticket_payload(payload)
        env_id = envelope_id(env) if keyring is not None else env["envelope_id"]
        if env_id in tickets:
            raise TurnpassError("BAD_CASE", f"重复票据信封: {env_id}")
        tickets[env_id] = env
        payload_by_env[env_id] = payload

    events: list[BackendEvent] = []
    seen_events: set[str] = set()
    for raw in doc.get("events", []):
        ev = _parse_event(raw, payload_by_env, seen_events)
        events.append(ev)

    raw_scans = doc.get("scans")
    if not isinstance(raw_scans, list) or not raw_scans:
        raise TurnpassError("BAD_CASE", "scans 必须是非空数组")
    scans: list[ScanRecord] = []
    seen_records: set[str] = set()
    for raw in raw_scans:
        if not isinstance(raw, dict):
            raise TurnpassError("BAD_CASE", "扫描记录必须是对象")
        rid = raw.get("record_id")
        if not isinstance(rid, str) or not rid:
            raise TurnpassError("BAD_CASE", "record_id 必须是非空字符串")
        if rid in seen_records:
            raise TurnpassError("BAD_CASE", f"重复 record_id: {rid}")
        seen_records.add(rid)
        gate_id = raw.get("gate_id")
        if gate_id not in gates:
            raise TurnpassError("BAD_CASE", f"记录 {rid} 引用未知闸口 {gate_id}")
        env_id = raw.get("envelope_id")
        if env_id not in tickets:
            raise TurnpassError("BAD_CASE", f"记录 {rid} 引用未知票据信封 {env_id}")
        observed_at = _int_field(raw, "observed_at", rid)
        commit_seq = _int_field(raw, "commit_seq", rid)
        commit_at = _int_field(raw, "commit_at", rid)
        scans.append(
            ScanRecord(
                record_id=rid,
                gate_id=gate_id,
                observed_at=observed_at,
                envelope_id=env_id,
                commit_seq=commit_seq,
                commit_at=commit_at,
            )
        )

    candidate = doc.get("candidate")
    if candidate not in seen_records:
        raise TurnpassError("BAD_CASE", "candidate 必须是 scans 中存在的 record_id")

    case = AuditCase(
        gates=gates,
        tickets=tickets,
        scans=scans,
        events=events,
        candidate=candidate,
        extras={"payloads": payload_by_env},
    )
    _cross_check(case)
    return case


def _int_field(raw: dict, key: str, rid: str) -> int:
    val = raw.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise TurnpassError("BAD_CASE", f"记录 {rid} 的 {key} 必须是整数")
    return val


def _parse_event(
    raw: Any, payload_by_env: dict[str, dict], seen: set[str]
) -> BackendEvent:
    if not isinstance(raw, dict):
        raise TurnpassError("BAD_CASE", "后台事件必须是对象")
    kind = raw.get("kind")
    if kind not in ("issue", "reschedule", "revoke"):
        raise TurnpassError("BAD_CASE", f"未知事件类型 {kind}")
    event_id = raw.get("event_id")
    if not isinstance(event_id, str) or not event_id or event_id in seen:
        raise TurnpassError("BAD_CASE", "event_id 缺失或重复")
    seen.add(event_id)
    env_id = raw.get("envelope_id")
    if env_id not in payload_by_env:
        raise TurnpassError("BAD_CASE", f"事件 {event_id} 引用未知信封 {env_id}")
    at = raw.get("at")
    if isinstance(at, bool) or not isinstance(at, int):
        raise TurnpassError("BAD_CASE", f"事件 {event_id} 的 at 必须是整数")
    commit_seq = raw.get("commit_seq")
    if isinstance(commit_seq, bool) or not isinstance(commit_seq, int):
        raise TurnpassError("BAD_CASE", f"事件 {event_id} 的 commit_seq 必须是整数")
    payload = payload_by_env[env_id]
    if at != payload["issued_at"]:
        raise TurnpassError(
            "BAD_CASE",
            f"事件 {event_id} 的 at={at} 与票据 issued_at={payload['issued_at']} 不一致",
        )
    replaces = raw.get("replaces")
    if kind == "reschedule":
        if replaces != payload["replaces"]:
            raise TurnpassError(
                "BAD_CASE", f"事件 {event_id} 的 replaces 与票据信封不一致"
            )
    elif replaces is not None:
        raise TurnpassError("BAD_CASE", f"事件 {event_id} 只有 reschedule 才能带 replaces")
    return BackendEvent(
        event_id=event_id,
        kind=kind,
        at=at,
        envelope_id=env_id,
        commit_seq=commit_seq,
        replaces=replaces,
        ticket_id=payload["ticket_id"],
    )


def _cross_check(case: AuditCase) -> None:
    payloads = case.extras["payloads"]
    # 改期链引用必须存在；同票代际严格递增
    by_ticket: dict[str, list[tuple[int, str]]] = {}
    for env_id, payload in payloads.items():
        by_ticket.setdefault(payload["ticket_id"], []).append(
            (payload["generation"], env_id)
        )
        if payload["generation"] > 1:
            if payload["replaces"] not in payloads:
                raise TurnpassError(
                    "BAD_CASE",
                    f"票据 {env_id} 的 replaces={payload['replaces']} 不存在",
                )
            parent = payloads[payload["replaces"]]
            if parent["ticket_id"] != payload["ticket_id"]:
                raise TurnpassError("BAD_CASE", "改期链跨 ticket_id，不允许")
            if parent["generation"] != payload["generation"] - 1:
                raise TurnpassError("BAD_CASE", "改期代际必须连续递增")
            if parent["session"] != payload["session"]:
                raise TurnpassError("BAD_CASE", "改期不得偷换场次（session 必须一致）")
    for ticket_id, gens in by_ticket.items():
        generations = sorted(g for g, _ in gens)
        if generations != list(range(1, len(generations) + 1)):
            raise TurnpassError(f"BAD_CASE", f"票据 {ticket_id} 代际不从 1 连续")
    # 事件与信封一一对应
    env_with_event = {ev.envelope_id for ev in case.events}
    missing = set(payloads) - env_with_event
    if missing:
        raise TurnpassError("BAD_CASE", f"信封缺少签发/改期事件: {sorted(missing)}")
    if len(env_with_event) != len(case.events):
        raise TurnpassError("BAD_CASE", "一个信封只能对应一个后台事件")
    # 提交序唯一
    seqs = [s.commit_seq for s in case.scans] + [e.commit_seq for e in case.events]
    if len(seqs) != len(set(seqs)):
        raise TurnpassError("BAD_CASE", "commit_seq 必须全局唯一")


# ---------------------------------------------------------------------------
# 基础差分系统
# ---------------------------------------------------------------------------


def _nodes(dcs: DiffSystem, case: AuditCase) -> tuple[dict[str, int], dict[str, int]]:
    # 偏移节点表示负偏移 q=-offset，使现场关系 t+offset=observed 变为
    # 合法差分约束 t-q=observed。偏移 [lo,hi] 映射为 q∈[-hi,-lo]。
    off_nodes = {
        gid: dcs.node(f"negoffset:{gid}")
        for gid in sorted(case.gates)
    }
    time_nodes = {s.record_id: dcs.node(f"time:{s.record_id}") for s in case.scans}
    return off_nodes, time_nodes


def build_base_system(case: AuditCase) -> DiffSystem:
    """构造与接受/拒绝立场无关的公共约束（偏移域、读数、同闸口先后）。"""
    dcs = DiffSystem()
    off_nodes, time_nodes = _nodes(dcs, case)

    for gid, gate in case.gates.items():
        q = off_nodes[gid]
        # offset∈[lo,hi]，q=-offset，故 q∈[-hi,-lo]
        dcs.bound(
            q,
            -gate.offset_hi,
            -gate.offset_lo,
            f"闸口 {gid} 负偏移区间（offset∈[{gate.offset_lo},{gate.offset_hi}]）",
        )

    # t = observed - offset = observed + q
    # 即 t - q = observed，用两条边固定为等式：
    #   t - q <= observed 与 q - t <= -observed
    for s in case.scans:
        t = time_nodes[s.record_id]
        q = off_nodes[s.gate_id]
        dcs.add_edge(t, q, s.observed_at, f"{s.record_id} 读数 t-q<=observed")
        dcs.add_edge(q, t, -s.observed_at, f"{s.record_id} 读数 q-t<=-observed")

    # 同闸口：本地读数先后即真实时间先后；读数相等则真实时间相等。
    # t = observed + q，同闸口 q 相同，故 t_b - t_a = observed_b-observed_a。
    by_gate: dict[str, list[ScanRecord]] = {}
    for s in case.scans:
        by_gate.setdefault(s.gate_id, []).append(s)
    for gate_id, group in by_gate.items():
        group.sort(key=lambda x: (x.observed_at, x.record_id))
        for a, b in zip(group, group[1:]):
            ta, tb = time_nodes[a.record_id], time_nodes[b.record_id]
            delta = b.observed_at - a.observed_at
            if delta == 0:
                dcs.add_edge(ta, tb, 0, f"{a.record_id}/{b.record_id} 同读数同时刻")
                dcs.add_edge(tb, ta, 0, f"{a.record_id}/{b.record_id} 同读数同时刻")
            else:
                # t_b - t_a = delta，先加 t_b-t_a<=delta，再压下界 t_a-t_b<=-delta
                dcs.add_edge(
                    tb, ta, delta,
                    f"{gate_id} 同闸口先后：{b.record_id}-{a.record_id} t_b-t_a<={delta}",
                )
                dcs.add_edge(
                    ta, tb, -delta,
                    f"{gate_id} 同闸口先后：{a.record_id} 早于 {b.record_id}",
                )
    dcs.solve()
    return dcs


def _payload(case: AuditCase, env_id: str) -> dict:
    return case.extras["payloads"][env_id]


def _death_at(case: AuditCase, env_id: str) -> int | None:
    """信封的死亡时刻：改期替换或作废的最早精确时间；无则 None。"""
    deaths: list[int] = []
    ticket_id = _payload(case, env_id)["ticket_id"]
    for ev in case.events:
        if ev.kind == "reschedule" and ev.replaces == env_id:
            deaths.append(ev.at)
        if ev.kind == "revoke" and ev.ticket_id == ticket_id:
            deaths.append(ev.at)
    return min(deaths) if deaths else None


def _event_commit(case: AuditCase, env_id: str) -> int:
    for ev in case.events:
        if ev.envelope_id == env_id:
            return ev.commit_seq
    raise KeyError(env_id)


def _revoke_commit_before(case: AuditCase, scan: ScanRecord) -> BackendEvent | None:
    ticket_id = _payload(case, scan.envelope_id)["ticket_id"]
    for ev in case.events:
        if (
            ev.kind == "revoke"
            and ev.ticket_id == ticket_id
            and ev.commit_seq < scan.commit_seq
        ):
            return ev
    return None


def hard_reject_reason(case: AuditCase, scan: ScanRecord) -> str | None:
    """与偏移无关、任何解释都成立的拒绝理由。"""
    gate = case.gates[scan.gate_id]
    payload = _payload(case, scan.envelope_id)
    if payload["session"] not in gate.sessions:
        return (
            f"SESSION_MISMATCH：闸口 {scan.gate_id} 不受理场次 "
            f"{payload['session']}"
        )
    issue_commit = _event_commit(case, scan.envelope_id)
    if scan.commit_seq < issue_commit:
        return (
            f"COMMIT_BEFORE_ISSUE：扫描提交序 {scan.commit_seq} 早于该代票据"
            f"签发事件提交序 {issue_commit}"
        )
    revoked = _revoke_commit_before(case, scan)
    if revoked is not None:
        return (
            f"REVOKE_KNOWN_AT_COMMIT：作废事件 {revoked.event_id}"
            f"（提交序 {revoked.commit_seq}）在本扫描提交前已入账"
        )
    return None


def _add_liveness_edges(
    dcs: DiffSystem,
    case: AuditCase,
    scan: ScanRecord,
    time_nodes: dict[str, int],
    tag: str,
) -> None:
    """接受该扫描所需的窗口/存活期边：issue ≤ t ∈ [ws,we] 且 t < death。"""
    payload = _payload(case, scan.envelope_id)
    t = time_nodes[scan.record_id]
    dcs.add_edge(
        dcs.node("ZERO"), t, -payload["window_start"],
        f"{tag} 窗口下界 t>={payload['window_start']}",
    )
    dcs.add_edge(
        t, dcs.node("ZERO"), payload["window_end"],
        f"{tag} 窗口上界 t<={payload['window_end']}",
    )
    dcs.add_edge(
        dcs.node("ZERO"), t, -payload["issued_at"],
        f"{tag} 签发时刻 t>={payload['issued_at']}",
    )
    death = _death_at(case, scan.envelope_id)
    if death is not None:
        dcs.add_edge(
            t, dcs.node("ZERO"), death - 1,
            f"{tag} 存活期严格早于死亡时刻 {death}（t<={death - 1}）",
        )


def _provably_invalid(
    base: DiffSystem, case: AuditCase, scan: ScanRecord, time_nodes: dict[str, int]
) -> bool:
    """在基础系统的所有可行解释里都不可能成为有效扫描。"""
    if hard_reject_reason(case, scan) is not None:
        return True
    payload = _payload(case, scan.envelope_id)
    lo, hi = base.bounds(time_nodes[scan.record_id])
    if hi < payload["window_start"] or lo > payload["window_end"]:
        return True
    if lo < payload["issued_at"] and hi < payload["issued_at"]:
        return True
    death = _death_at(case, scan.envelope_id)
    if death is not None and lo >= death:
        return True
    return False


# ---------------------------------------------------------------------------
# 接受可行性
# ---------------------------------------------------------------------------


def accept_feasible(case: AuditCase) -> tuple[bool, DiffSystem | None, list[dict]]:
    """是否存在合法解释接受候选扫描；失败时附带边界冲突。

    对同一信封的每个"可能有效"的竞争扫描，候选被接受只有两条互斥途径：

    * 竞争扫描在此解释中无效（窗口外/未签发/已死亡，给存活期取反边）；
    * 或它有效但真实时间**严格更晚**（``t_other > t_candidate``）。
      真实时间相等（含同闸口同读数）时首兑保护拒绝候选，平局不接受。

    同闸口读数先后是物理事实，由基础系统的同闸口边强制，任何分支都
    无法违反。析取约束用分支定界：每个竞争扫描二分，每个分支先求解
    可行性再递归，任一分支可行即存在接受解释。
    """
    candidate = _scan(case, case.candidate)
    hard = hard_reject_reason(case, candidate)
    if hard is not None:
        return False, None, [{"kind": "hard_rule", "rule": hard}]

    base = build_base_system(case)
    if not base.feasible:
        return False, base, [
            {"kind": "ordering", "negative_cycles": base.cycle_report()}
        ]

    base_nodes = {
        s.record_id: base.node(f"time:{s.record_id}") for s in case.scans
    }
    rivals = [
        s for s in case.scans
        if s.record_id != candidate.record_id and s.envelope_id == candidate.envelope_id
        and not _provably_invalid(base, case, s, base_nodes)
    ]

    found: DiffSystem | None = None

    def build_dcs() -> DiffSystem:
        dcs = build_base_system(case)
        nodes = {s.record_id: dcs.node(f"time:{s.record_id}") for s in case.scans}
        _add_liveness_edges(dcs, case, candidate, nodes, f"候选 {candidate.record_id}")
        return dcs

    def search(index: int, dcs: DiffSystem) -> bool:
        nonlocal found
        if found is not None:
            return True
        if index == len(rivals):
            dcs.solve()
            if dcs.feasible:
                found = dcs
            return found is not None

        other = rivals[index]
        nodes = {s.record_id: dcs.node(f"time:{s.record_id}") for s in case.scans}
        t_o, t_c = nodes[other.record_id], nodes[candidate.record_id]

        # 分支 A：竞争扫描严格更晚 t_o - t_c >= 1 => t_c - t_o <= -1。
        # 同闸口物理先后若要求 t_o <= t_c，此分支立即不可行，求解即负环。
        branch_a = _clone_edges(dcs)
        na = {s.record_id: branch_a.node(f"time:{s.record_id}") for s in case.scans}
        branch_a.add_edge(
            na[candidate.record_id], na[other.record_id], -1,
            f"首兑保护：{other.record_id} 必须严格晚于候选 {candidate.record_id}",
        )
        branch_a.solve()
        if branch_a.feasible and search(index + 1, branch_a):
            return True

        # 分支 B：竞争扫描在此解释中无效（窗口外/未签发/已死亡，任一即可）
        payload_o = _payload(case, other.envelope_id)
        invalid_branches: list[DiffSystem] = []

        b_low = _clone_edges(dcs)
        nl = {s.record_id: b_low.node(f"time:{s.record_id}") for s in case.scans}
        b_low.add_edge(
            nl[other.record_id], 0, payload_o["window_start"] - 1,
            f"{other.record_id} 窗口外：t<={payload_o['window_start'] - 1}",
        )
        b_low.solve()
        if b_low.feasible:
            invalid_branches.append(b_low)

        b_high = _clone_edges(dcs)
        nh = {s.record_id: b_high.node(f"time:{s.record_id}") for s in case.scans}
        b_high.add_edge(
            0, nh[other.record_id], -(payload_o["window_end"] + 1),
            f"{other.record_id} 窗口外：t>={payload_o['window_end'] + 1}",
        )
        b_high.solve()
        if b_high.feasible:
            invalid_branches.append(b_high)

        b_early = _clone_edges(dcs)
        ne = {s.record_id: b_early.node(f"time:{s.record_id}") for s in case.scans}
        b_early.add_edge(
            ne[other.record_id], 0, payload_o["issued_at"] - 1,
            f"{other.record_id} 未签发：t<={payload_o['issued_at'] - 1}",
        )
        b_early.solve()
        if b_early.feasible:
            invalid_branches.append(b_early)

        death = _death_at(case, other.envelope_id)
        if death is not None:
            b_dead = _clone_edges(dcs)
            nd = {s.record_id: b_dead.node(f"time:{s.record_id}") for s in case.scans}
            b_dead.add_edge(
                0, nd[other.record_id], -death,
                f"{other.record_id} 已死亡：t>={death}",
            )
            b_dead.solve()
            if b_dead.feasible:
                invalid_branches.append(b_dead)

        for branch in invalid_branches:
            if search(index + 1, branch):
                return True
        return False

    if search(0, build_dcs()):
        return True, found, []
    # 所有分支都不可行：用强制严格更晚的汇总系统取完整边界冲突
    witness = build_dcs()
    for other in rivals:
        nodes = {s.record_id: witness.node(f"time:{s.record_id}") for s in case.scans}
        witness.add_edge(
            nodes[candidate.record_id], nodes[other.record_id], -1,
            f"首兑保护（汇总）：{other.record_id} 必须严格晚于候选",
        )
    witness.solve()
    conflicts = _explain_failure(
        witness, case, candidate,
        {s.record_id: witness.node(f"time:{s.record_id}") for s in case.scans},
    )
    return False, witness, conflicts


def _clone_edges(dcs: DiffSystem) -> DiffSystem:
    """复制一个同构系统（节点与边一致，重新求解）。"""
    clone = DiffSystem()
    for name in dcs.names[1:]:
        clone.node(name)
    for e in dcs.edges:
        clone.add_edge(e.u, e.v, e.w, e.note)
    return clone


def _explain_failure(
    dcs: DiffSystem,
    case: AuditCase,
    candidate: ScanRecord,
    time_nodes: dict[str, int],
) -> list[dict]:
    payload = _payload(case, candidate.envelope_id)
    conflicts: list[dict] = []
    cycles = dcs.cycle_report()
    if cycles:
        conflicts.append(
            {
                "kind": "ordering",
                "variable": f"time:{candidate.record_id}",
                "negative_cycles": cycles,
                "recompute": {
                    "formula": "沿环求和权重，结果为负即无整数偏移可满足全部边",
                    "observed_at": candidate.observed_at,
                    "gate": candidate.gate_id,
                },
            }
        )
    t_node = time_nodes[candidate.record_id]
    window_edges = [
        e for e in dcs.tight_window_edges(t_node)
        if e.get("because", "").startswith(("候选", "闸口"))
    ]
    conflicts.append(
        {
            "kind": "window",
            "variable": f"time:{candidate.record_id}",
            "window": [payload["window_start"], payload["window_end"]],
            "edges": window_edges,
            "recompute": {
                "formula": "t = observed_at - offset，offset 受闸口区间与同闸口先后约束",
                "observed_at": candidate.observed_at,
                "gate": candidate.gate_id,
            },
        }
    )
    return conflicts


# ---------------------------------------------------------------------------
# 拒绝可行性：四类可实现理由 R1-R3 + 硬规则
# ---------------------------------------------------------------------------


def reject_feasible(case: AuditCase) -> tuple[bool, list[dict], list[dict]]:
    """返回（是否可拒绝，可实现理由的边界证据，全部理由的试算记录）。"""
    candidate = _scan(case, case.candidate)
    hard = hard_reject_reason(case, candidate)
    trials: list[dict] = []
    if hard is not None:
        return True, [{"kind": "hard_rule", "rule": hard}], [
            {"reason": "R0", "realizable": True, "because": hard}
        ]

    base = build_base_system(case)
    if not base.feasible:
        return False, [], [
            {
                "reason": "R0",
                "realizable": False,
                "because": "基础系统无解",
                "negative_cycles": base.cycle_report(),
            }
        ]
    time_nodes = {s.record_id: base.node(f"time:{s.record_id}") for s in case.scans}
    t_node = time_nodes[candidate.record_id]
    lo, hi = base.bounds(t_node)
    payload = _payload(case, candidate.envelope_id)
    evidence: list[dict] = []

    # R1：窗口外
    r1 = lo < payload["window_start"] or hi > payload["window_end"]
    trials.append(
        {
            "reason": "R1_OUT_OF_WINDOW",
            "realizable": r1,
            "achievable_true_time": [lo, hi],
            "window": [payload["window_start"], payload["window_end"]],
            "recompute": "可行真实时间是整数区间 [lo,hi]，与窗口不重合即存在拒绝解释",
        }
    )
    if r1:
        evidence.append(
            {
                "kind": "window",
                "reason": "R1_OUT_OF_WINDOW",
                "variable": f"time:{candidate.record_id}",
                "achievable": [lo, hi],
                "required": [payload["window_start"], payload["window_end"]],
                "edges": base.tight_window_edges(t_node),
            }
        )

    # R2：未签发或已死亡（改期/作废）
    r2_early = lo < payload["issued_at"]
    death = _death_at(case, candidate.envelope_id)
    r2_dead = death is not None and hi >= death
    trials.append(
        {
            "reason": "R2_NOT_LIVE",
            "realizable": r2_early or r2_dead,
            "achievable_true_time": [lo, hi],
            "issued_at": payload["issued_at"],
            "death_at": death,
            "recompute": "存在 t<issued_at（未签发）或 t>=death_at（已改期/作废）的整数赋值",
        }
    )
    if r2_early or r2_dead:
        evidence.append(
            {
                "kind": "liveness",
                "reason": "R2_NOT_LIVE",
                "variable": f"time:{candidate.record_id}",
                "achievable": [lo, hi],
                "issued_at": payload["issued_at"],
                "death_at": death,
            }
        )

    # R3：同信封另一扫描在严格更早的真实时间有效兑付
    r3_any = False
    r3_detail = []
    for other in case.scans:
        if other.record_id == candidate.record_id or other.envelope_id != candidate.envelope_id:
            continue
        dcs = build_base_system(case)
        nodes = {s.record_id: dcs.node(f"time:{s.record_id}") for s in case.scans}
        _add_liveness_edges(dcs, case, other, nodes, f"竞争扫描 {other.record_id}")
        t_o, t_c = nodes[other.record_id], nodes[candidate.record_id]
        # t_c - t_o >= 1  =>  t_o - t_c <= -1
        dcs.add_edge(
            t_o, t_c, -1,
            f"双花：{other.record_id} 严格早于候选 {candidate.record_id}",
        )
        dcs.solve()
        ok = dcs.feasible
        r3_detail.append({"winner": other.record_id, "realizable": ok})
        if ok and not r3_any:
            r3_any = True
            evidence.append(
                {
                    "kind": "ordering",
                    "reason": "R3_DOUBLE_SPEND",
                    "winner": other.record_id,
                    "loser": candidate.record_id,
                    "recompute": "在该解释中竞争扫描满足全部存活期边且真实时间严格更早",
                }
            )
    trials.append({"reason": "R3_DOUBLE_SPEND", "realizable": r3_any, "trials": r3_detail})

    realizable = r1 or r2_early or r2_dead or r3_any
    return realizable, evidence, trials


def _scan(case: AuditCase, rid: str) -> ScanRecord:
    for s in case.scans:
        if s.record_id == rid:
            return s
    raise TurnpassError("BAD_CASE", f"未知记录 {rid}")


# ---------------------------------------------------------------------------
# 最短反例（贪心删除保持结论的最小子集）
# ---------------------------------------------------------------------------


def _subset_case(case: AuditCase, keep: set[str]) -> AuditCase:
    scans = [s for s in case.scans if s.record_id in keep]
    kept_envs = {s.envelope_id for s in scans}
    # 保留这些信封链上的全部祖先
    payloads = case.extras["payloads"]
    chain: set[str] = set()
    for env_id in kept_envs:
        cur = env_id
        while cur is not None:
            if cur in chain:
                break
            chain.add(cur)
            cur = payloads[cur]["replaces"]
    events = [ev for ev in case.events if ev.envelope_id in chain]
    used_gates = {s.gate_id for s in scans}
    gates = {gid: g for gid, g in case.gates.items() if gid in used_gates}
    sub = AuditCase(
        gates=gates,
        tickets={k: v for k, v in case.tickets.items() if k in chain},
        scans=scans,
        events=events,
        candidate=case.candidate,
        extras={"payloads": {k: v for k, v in payloads.items() if k in chain}},
    )
    return sub


def _greedy_subset(case: AuditCase, predicate, target: bool) -> list[str]:
    keep = {s.record_id for s in case.scans}
    candidate = case.candidate
    # 与候选同信封、同闸口的记录优先参与尝试，结论更聚焦
    cand = _scan(case, candidate)
    def rank(rid: str) -> tuple[int, str]:
        s = _scan(case, rid)
        if rid == candidate:
            return (0, rid)
        if s.envelope_id == cand.envelope_id:
            return (1, rid)
        if s.gate_id == cand.gate_id:
            return (2, rid)
        return (3, rid)

    for rid in sorted(keep, key=rank):
        if rid == candidate:
            continue
        trial = set(keep)
        trial.discard(rid)
        sub = _subset_case(case, trial)
        if predicate(sub) == target:
            keep = trial
    return sorted(keep)


def _accept_predicate(case: AuditCase) -> bool:
    ok, _, _ = accept_feasible(case)
    return ok


def _reject_predicate(case: AuditCase) -> bool:
    ok, _, _ = reject_feasible(case)
    return ok


# ---------------------------------------------------------------------------
# 总入口
# ---------------------------------------------------------------------------


def audit(case: AuditCase) -> AuditResult:
    base = build_base_system(case)
    if not base.feasible:
        return AuditResult(
            verdict="INCONSISTENT_CASE",
            accept_feasible=False,
            reject_feasible=False,
            hard_reject=None,
            forcing_subset=sorted(s.record_id for s in case.scans),
            opposite_blocked=None,
            boundary_conflicts=[
                {"kind": "ordering", "negative_cycles": base.cycle_report()}
            ],
            details={"message": "基础差分系统出现负环，夹具本身无任何合法解释"},
        )

    can_accept, _, accept_conflicts = accept_feasible(case)
    can_reject, reject_evidence, trials = reject_feasible(case)
    hard = hard_reject_reason(case, _scan(case, case.candidate))

    if can_accept and can_reject:
        verdict = "BOTH"
        forcing = sorted(s.record_id for s in case.scans)
        accept_witness = _greedy_subset(case, _accept_predicate, True)
        reject_witness = _greedy_subset(case, _reject_predicate, True)
        blocked = None
    elif can_accept:
        verdict = "ACCEPT"
        forcing = _greedy_subset(case, _reject_predicate, False)
        accept_witness, reject_witness = forcing, []
        blocked = "REJECT"
    else:
        verdict = "REJECT"
        forcing = _greedy_subset(case, _accept_predicate, False)
        accept_witness, reject_witness = [], forcing
        blocked = "ACCEPT"

    return AuditResult(
        verdict=verdict,
        accept_feasible=can_accept,
        reject_feasible=can_reject,
        hard_reject=hard,
        forcing_subset=forcing,
        opposite_blocked=blocked,
        boundary_conflicts=accept_conflicts + reject_evidence,
        accept_witness=accept_witness,
        reject_witness=reject_witness,
        details={"reject_reason_trials": trials, "gate_count": len(case.gates)},
    )
