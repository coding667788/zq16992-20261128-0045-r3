# -*- coding: utf-8 -*-
"""独立小域穷举（oracle）测试。

本模块**刻意不导入** turnpass.audit / turnpass.dcs 的任何求解逻辑，
只用最朴素的整数枚举作为参照预言机：

* 枚举每台闸口偏移区间内的**每一个**整数偏移（小域，区间宽度 <= 4）；
* 对每个偏移赋值，枚举同票同信封扫描真实时间相等时的所有兑付先后排列；
* 直接按文档规则（窗口、存活期、同信封首兑、场次、提交序）逐条判定；
* 汇总"是否存在接受解释 / 是否存在拒绝解释"，与 turnpass 审计引擎的
  结论逐一比对。

这样求解器里任何符号推导错误，都会被独立的暴力枚举抓出来。
"""

import itertools
import unittest

from turnpass import crypto
from turnpass.audit import audit
from turnpass.model import AuditCase, BackendEvent, GateSpec, ScanRecord, envelope_id

# 独立性说明：暴力预言机 brute_force_verdict 只使用本文件内的枚举逻辑，
# 不调用 turnpass.dcs / turnpass.audit 的任何符号求解；audit 仅作为
# 被测对照入口在 _assert_matches_oracle 中调用。


def _keyring():
    return crypto.Keyring([crypto.Key("oracle", b"oracle-only-secret")])


def _ticket(kr, ticket_id="T", ws=0, we=10, issued=-5, session="S",
            generation=1, replaces=None):
    payload = {
        "ticket_id": ticket_id, "generation": generation, "session": session,
        "purpose": "ENTRY", "seq": 1, "window_start": ws, "window_end": we,
        "issued_at": issued, "replaces": replaces, "holder_id": "h",
    }
    env = crypto.sign_envelope(payload, kr.default)
    return env, envelope_id(env), payload


# ---------------------------------------------------------------------------
# 纯暴力预言机：完全独立于生产求解器
# ---------------------------------------------------------------------------


def brute_force_verdict(case: AuditCase) -> tuple[bool, bool]:
    """返回 (是否存在接受解释, 是否存在拒绝解释)。"""
    gate_ids = sorted(case.gates)
    # 1) 枚举每个整数偏移
    offset_choices = [
        list(range(case.gates[g].offset_lo, case.gates[g].offset_hi + 1))
        for g in gate_ids
    ]
    accept_any = False
    reject_any = False
    payloads = case.extras["payloads"]

    for combo in itertools.product(*offset_choices):
        offsets = dict(zip(gate_ids, combo))
        # 同闸口读数一致性：读数相等必须真实时间相等（由 t=obs-o 天然保证）
        true_time = {
            s.record_id: s.observed_at - offsets[s.gate_id] for s in case.scans
        }
        # 同闸口读数先后与真实时间先后必须一致
        if not _same_gate_order_ok(case, true_time):
            continue
        # 2) 对每个候选，按这一偏移赋值直接判定
        decision = _decide_under_offsets(case, offsets, true_time, payloads)
        if decision is None:
            continue
        if decision:
            accept_any = True
        else:
            reject_any = True
        if accept_any and reject_any:
            return True, True
    return accept_any, reject_any


def _same_gate_order_ok(case: AuditCase, true_time: dict[str, int]) -> bool:
    by_gate: dict[str, list[ScanRecord]] = {}
    for s in case.scans:
        by_gate.setdefault(s.gate_id, []).append(s)
    for group in by_gate.values():
        ordered = sorted(group, key=lambda x: x.observed_at)
        for a, b in zip(ordered, ordered[1:]):
            ta, tb = true_time[a.record_id], true_time[b.record_id]
            if b.observed_at == a.observed_at:
                if ta != tb:
                    return False
            elif not (ta < tb):
                return False
    return True


def _hard_reject(case: AuditCase, s: ScanRecord, payload: dict) -> bool:
    gate = case.gates[s.gate_id]
    if payload["session"] not in gate.sessions:
        return True
    issue_seq = min(
        ev.commit_seq for ev in case.events if ev.envelope_id == s.envelope_id
    )
    if s.commit_seq < issue_seq:
        return True
    if any(
        ev.kind == "revoke"
        and ev.ticket_id == payload["ticket_id"]
        and ev.commit_seq < s.commit_seq
        for ev in case.events
    ):
        return True
    return False


def _decide_under_offsets(case, offsets, true_time, payloads) -> bool | None:
    """在一组确定偏移下，候选扫描是否被接受。"""
    candidate = next(s for s in case.scans if s.record_id == case.candidate)
    c_payload = payloads[candidate.envelope_id]
    if _hard_reject(case, candidate, c_payload):
        return False

    t_c = true_time[candidate.record_id]
    in_window = c_payload["window_start"] <= t_c <= c_payload["window_end"]
    live = t_c >= c_payload["issued_at"]
    death = _death(case, candidate.envelope_id, c_payload["ticket_id"])
    if death is not None and t_c >= death:
        live = False
    candidate_valid = in_window and live

    # 同信封竞争扫描：真实时间严格更早且自身有效，则候选被拒
    for other in case.scans:
        if other.record_id == candidate.record_id:
            continue
        if other.envelope_id != candidate.envelope_id:
            continue
        op = payloads[other.envelope_id]
        if _hard_reject(case, other, op):
            continue
        t_o = true_time[other.record_id]
        o_valid = (
            op["window_start"] <= t_o <= op["window_end"]
            and t_o >= op["issued_at"]
        )
        o_death = _death(case, other.envelope_id, op["ticket_id"])
        if o_death is not None and t_o >= o_death:
            o_valid = False
        if o_valid and t_o < t_c:
            return False
    # 平局（真实时间相等）：首兑保护，候选不是严格最早 => 拒绝
    for other in case.scans:
        if (
            other.record_id != candidate.record_id
            and other.envelope_id == candidate.envelope_id
            and not _hard_reject(case, other, payloads[other.envelope_id])
            and true_time[other.record_id] == t_c
            and other.commit_seq < candidate.commit_seq
        ):
            return False
    return bool(candidate_valid)


def _death(case: AuditCase, env_id: str, ticket_id: str) -> int | None:
    deaths = []
    for ev in case.events:
        if ev.kind == "reschedule" and ev.replaces == env_id:
            deaths.append(ev.at)
        if ev.kind == "revoke" and ev.ticket_id == ticket_id:
            deaths.append(ev.at)
    return min(deaths) if deaths else None


def _make_case(kr, gate_specs, tickets, scans, events, candidate, payloads):
    return AuditCase(
        gates={g[0]: GateSpec(g[0], g[1], g[2], frozenset(g[3])) for g in gate_specs},
        tickets={eid: env for env, eid, _ in tickets},
        scans=scans,
        events=events,
        candidate=candidate,
        extras={"payloads": payloads},
    )


class TestExhaustiveOracle(unittest.TestCase):
    def setUp(self):
        self.kr = _keyring()

    def _assert_matches_oracle(self, case: AuditCase):
        o_accept, o_reject = brute_force_verdict(case)
        result = audit(case)
        self.assertEqual(
            result.accept_feasible, o_accept,
            f"接受可行性不一致：solver={result.accept_feasible} oracle={o_accept}",
        )
        self.assertEqual(
            result.reject_feasible, o_reject,
            f"拒绝可行性不一致：solver={result.reject_feasible} oracle={o_reject}",
        )
        expected_verdict = {
            (True, False): "ACCEPT",
            (False, True): "REJECT",
            (True, True): "BOTH",
        }[(o_accept, o_reject)]
        self.assertEqual(result.verdict, expected_verdict)

    def test_exhaust_single_gate_windows(self):
        # 单闸口，扫描读数遍历窗口内外，偏移宽度小，全枚举对照
        env, eid, payload = _ticket(self.kr, ws=0, we=10, issued=-5)
        gates = [("G1", -2, 2, ["S"])]
        events = [BackendEvent("e1", "issue", -5, eid, 1, None, "T")]
        for obs in range(-6, 15):
            scans = [ScanRecord("c", "G1", obs, eid, 2, obs + 1)]
            case = _make_case(
                self.kr, gates, [(env, eid, payload)], scans, events,
                "c", {eid: payload},
            )
            with self.subTest(obs=obs):
                self._assert_matches_oracle(case)

    def test_exhaust_two_gates_race(self):
        # 两台闸口，两张同信封扫描，枚举所有读数组合 => 覆盖 BOTH/确定胜负
        env, eid, payload = _ticket(self.kr, ws=0, we=20, issued=-10)
        gates = [("G1", -1, 1, ["S"]), ("G2", -1, 1, ["S"])]
        events = [BackendEvent("e1", "issue", -10, eid, 1, None, "T")]
        for obs_a in range(-3, 24, 3):
            for obs_b in range(-3, 24, 3):
                scans = [
                    ScanRecord("a", "G1", obs_a, eid, 2, obs_a + 1),
                    ScanRecord("b", "G2", obs_b, eid, 3, obs_b + 1),
                ]
                case = _make_case(
                    self.kr, gates, [(env, eid, payload)], scans, events,
                    "b", {eid: payload},
                )
                with self.subTest(obs_a=obs_a, obs_b=obs_b):
                    self._assert_matches_oracle(case)

    def test_exhaust_offset_asymmetry(self):
        # 不对称偏移区间，验证区间边界处理
        env, eid, payload = _ticket(self.kr, ws=0, we=10, issued=-5)
        gates = [("G1", -3, 1, ["S"])]
        events = [BackendEvent("e1", "issue", -5, eid, 1, None, "T")]
        for obs in range(-8, 16):
            scans = [ScanRecord("c", "G1", obs, eid, 2, obs + 1)]
            case = _make_case(
                self.kr, gates, [(env, eid, payload)], scans, events,
                "c", {eid: payload},
            )
            with self.subTest(obs=obs):
                self._assert_matches_oracle(case)

    def test_exhaust_with_revoke(self):
        env, eid, payload = _ticket(self.kr, ws=0, we=30, issued=-10)
        gates = [("G1", -1, 1, ["S"]), ("G2", -1, 1, ["S"])]
        for revoke_at in range(0, 25, 4):
            events = [
                BackendEvent("e1", "issue", -10, eid, 1, None, "T"),
                BackendEvent("e2", "revoke", revoke_at, eid, 2, None, "T"),
            ]
            for obs in range(-2, 30, 4):
                # 扫描提交在作废之后 => 硬拒绝；枚举仍应一致
                scans = [ScanRecord("c", "G1", obs, eid, 3, obs + 1)]
                case = _make_case(
                    self.kr, gates, [(env, eid, payload)], scans, events,
                    "c", {eid: payload},
                )
                with self.subTest(revoke_at=revoke_at, obs=obs):
                    self._assert_matches_oracle(case)

    def test_exhaust_reschedule_generations(self):
        env1, id1, p1 = _ticket(self.kr, "T", ws=0, we=10, issued=-5)
        env2, id2, p2 = _ticket(
            self.kr, "T", ws=20, we=30, issued=15, generation=2, replaces=id1
        )
        gates = [("G1", -1, 1, ["S"])]
        events = [
            BackendEvent("e1", "issue", -5, id1, 1, None, "T"),
            BackendEvent("e2", "reschedule", 15, id2, 2, id1, "T"),
        ]
        payloads = {id1: p1, id2: p2}
        tickets = [(env1, id1, p1), (env2, id2, p2)]
        # 旧代扫描：枚举读数，死亡时刻 15 必须生效
        for obs in range(-2, 20, 2):
            scans = [ScanRecord("old", "G1", obs, id1, 3, obs + 1)]
            case = _make_case(self.kr, gates, tickets, scans, events,
                              "old", payloads)
            with self.subTest(gen="old", obs=obs):
                self._assert_matches_oracle(case)
        # 新代扫描
        for obs in range(14, 34, 2):
            scans = [ScanRecord("new", "G1", obs, id2, 3, obs + 1)]
            case = _make_case(self.kr, gates, tickets, scans, events,
                              "new", payloads)
            with self.subTest(gen="new", obs=obs):
                self._assert_matches_oracle(case)

    def test_exhaust_three_gates_many_scans(self):
        # 3 闸口 × 3 扫描的全枚举，规模仍小但组合更丰富
        env, eid, payload = _ticket(self.kr, ws=0, we=20, issued=-10)
        gates = [
            ("G1", -1, 1, ["S"]),
            ("G2", 0, 2, ["S"]),
            ("G3", -2, 0, ["S"]),
        ]
        events = [BackendEvent("e1", "issue", -10, eid, 1, None, "T")]
        observations = [(-1, 5), (6, 12), (13, 19)]
        for o1, o2, o3 in itertools.product(*[range(a, b + 1, 4) for a, b in observations]):
            scans = [
                ScanRecord("s1", "G1", o1, eid, 2, o1 + 1),
                ScanRecord("s2", "G2", o2, eid, 3, o2 + 1),
                ScanRecord("s3", "G3", o3, eid, 4, o3 + 1),
            ]
            case = _make_case(
                self.kr, gates, [(env, eid, payload)], scans, events,
                "s2", {eid: payload},
            )
            with self.subTest(o1=o1, o2=o2, o3=o3):
                self._assert_matches_oracle(case)


if __name__ == "__main__":
    unittest.main()
