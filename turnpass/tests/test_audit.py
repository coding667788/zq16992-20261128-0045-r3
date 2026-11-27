# -*- coding: utf-8 -*-
"""audit CASE 测试：全解释判决、硬规则、改期/作废、十亿偏移、最短反例。"""

import unittest

from turnpass import crypto
from turnpass.audit import MAX_GATES, audit, parse_case
from turnpass.model import AuditCase, BackendEvent, GateSpec, ScanRecord, envelope_id


def keyring():
    return crypto.Keyring([crypto.Key("test", b"unit-test-secret")])


def ticket(kr, ticket_id="T1", generation=1, replaces=None, ws=1000, we=1010,
           issued=990, session="S1"):
    payload = {
        "ticket_id": ticket_id,
        "generation": generation,
        "session": session,
        "purpose": "ENTRY",
        "seq": 1,
        "window_start": ws,
        "window_end": we,
        "issued_at": issued,
        "replaces": replaces,
        "holder_id": "fake-1",
    }
    env = crypto.sign_envelope(payload, kr.default)
    return env, envelope_id(env), payload


def gates(*specs):
    out = {}
    for gid, lo, hi, sessions in specs:
        out[gid] = GateSpec(gid, lo, hi, frozenset(sessions))
    return out


def case(kr, gate_map, ticket_env, scans, events, candidate):
    env_id = envelope_id(ticket_env)
    payloads = {env_id: crypto.verify_envelope(ticket_env, kr)}
    return AuditCase(
        gates=gate_map,
        tickets={env_id: ticket_env},
        scans=scans,
        events=events,
        candidate=candidate,
        extras={"payloads": payloads},
    )


def scan(rid, gid, obs, env_id, seq, at):
    return ScanRecord(rid, gid, obs, env_id, seq, at)


def issue_event(env_id, at, seq=1, ticket_id="T1"):
    return BackendEvent("ev1", "issue", at, env_id, seq, None, ticket_id)


class TestAuditVerdicts(unittest.TestCase):
    def setUp(self):
        self.kr = keyring()
        self.env, self.eid, _ = ticket(self.kr)
        self.g = gates(("G1", -2, 2, ["S1"]), ("G2", -2, 2, ["S1"]))

    def test_accept_when_locked_inside_window(self):
        # observed 1005，t∈[1003,1007] 恒在窗口 [1000,1010]
        c = case(
            self.kr, self.g, self.env,
            [scan("c1", "G1", 1005, self.eid, 2, 1006)],
            [issue_event(self.eid, 990)], "c1",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "ACCEPT")
        self.assertTrue(r.accept_feasible)
        self.assertFalse(r.reject_feasible)

    def test_reject_when_locked_outside_window(self):
        c = case(
            self.kr, self.g, self.env,
            [scan("c1", "G1", 1020, self.eid, 2, 1021)],
            [issue_event(self.eid, 990)], "c1",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "REJECT")
        self.assertFalse(r.accept_feasible)
        self.assertTrue(r.reject_feasible)
        self.assertIn("c1", r.forcing_subset)
        self.assertTrue(r.boundary_conflicts)

    def test_both_when_two_gates_ambiguous(self):
        # 两台闸口同读数，谁的真实时间更早存在两种解释
        c = case(
            self.kr, self.g, self.env,
            [
                scan("a", "G1", 1005, self.eid, 2, 1006),
                scan("b", "G2", 1005, self.eid, 3, 1006),
            ],
            [issue_event(self.eid, 990)], "b",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "BOTH")
        self.assertTrue(r.accept_feasible and r.reject_feasible)
        # BOTH 必须同时给出接受与拒绝的最小见证
        self.assertTrue(r.accept_witness and r.reject_witness)

    def test_hard_reject_session_mismatch(self):
        g = gates(("G1", -2, 2, ["OTHER"]))
        c = case(
            self.kr, g, self.env,
            [scan("c1", "G1", 1005, self.eid, 2, 1006)],
            [issue_event(self.eid, 990)], "c1",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "REJECT")
        self.assertIsNotNone(r.hard_reject)
        self.assertIn("SESSION_MISMATCH", r.hard_reject)

    def test_hard_reject_commit_before_issue(self):
        c = case(
            self.kr, self.g, self.env,
            [scan("c1", "G1", 1005, self.eid, 1, 1006)],
            [issue_event(self.eid, 990, seq=5)], "c1",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "REJECT")
        self.assertIn("COMMIT_BEFORE_ISSUE", r.hard_reject)

    def test_same_gate_equal_readings_are_simultaneous(self):
        # 同闸口两次相同读数 => 真实时间相等 => 第二张必因双花平局被拒
        c = case(
            self.kr, self.g, self.env,
            [
                scan("a", "G1", 1005, self.eid, 2, 1006),
                scan("b", "G1", 1005, self.eid, 3, 1006),
            ],
            [issue_event(self.eid, 990)], "b",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "REJECT")


class TestRescheduleAndRevoke(unittest.TestCase):
    def setUp(self):
        self.kr = keyring()
        self.g = gates(("G1", -2, 2, ["S1"]), ("G2", -2, 2, ["S1"]))
        self.env1, self.id1, p1 = ticket(self.kr, generation=1, ws=1000, we=1010)
        self.env2, self.id2, _ = ticket(
            self.kr, generation=2, replaces=self.id1, ws=2000, we=2010, issued=1500
        )

    def _two_gen_case(self, scans, candidate):
        payloads = {
            self.id1: crypto.verify_envelope(self.env1, self.kr),
            self.id2: crypto.verify_envelope(self.env2, self.kr),
        }
        events = [
            BackendEvent("e1", "issue", 990, self.id1, 1, None, "T1"),
            BackendEvent("e2", "reschedule", 1500, self.id2, 2, self.id1, "T1"),
        ]
        return AuditCase(
            gates=self.g,
            tickets={self.id1: self.env1, self.id2: self.env2},
            scans=scans, events=events, candidate=candidate,
            extras={"payloads": payloads},
        )

    def test_old_generation_window_cannot_be_reused(self):
        # 用旧信封在新窗口时段兑付：旧代在 t>=1500 已死亡
        c = self._two_gen_case(
            [scan("old", "G1", 1600, self.id1, 3, 1601)], "old"
        )
        r = audit(c)
        self.assertEqual(r.verdict, "REJECT")

    def test_new_generation_accepted_in_new_window(self):
        c = self._two_gen_case(
            [scan("new", "G1", 2005, self.id2, 3, 2006)], "new"
        )
        r = audit(c)
        self.assertEqual(r.verdict, "ACCEPT")

    def test_revoke_blocks_later_scan(self):
        env, eid, _ = ticket(self.kr)
        payloads = {eid: crypto.verify_envelope(env, self.kr)}
        events = [
            BackendEvent("e1", "issue", 990, eid, 1, None, "T1"),
            BackendEvent("e2", "revoke", 1005, eid, 2, None, "T1"),
        ]
        c = AuditCase(
            gates=self.g, tickets={eid: env},
            scans=[scan("s", "G1", 1007, eid, 3, 1008)],
            events=events, candidate="s", extras={"payloads": payloads},
        )
        r = audit(c)
        self.assertEqual(r.verdict, "REJECT")
        # 作废提交早于扫描提交 => 硬拒绝
        self.assertIsNotNone(r.hard_reject)


class TestScaleAndParsing(unittest.TestCase):
    def test_billion_offset_does_not_enumerate(self):
        kr = keyring()
        env, eid, _ = ticket(kr)
        g = gates(("G1", -10**9, 10**9, ["S1"]))
        # observed=1005，真实时间可在 [1005-1e9,1005+1e9]，窗口可进可出 => BOTH
        c = case(
            kr, g, env,
            [scan("s", "G1", 1005, eid, 2, 1006)],
            [issue_event(eid, 990)], "s",
        )
        r = audit(c)
        self.assertEqual(r.verdict, "BOTH")

    def test_max_gate_count_accepted(self):
        kr = keyring()
        env, eid, _ = ticket(kr)
        gs = gates(*[(f"G{i}", -1, 1, ["S1"]) for i in range(MAX_GATES)])
        c = case(
            kr, gs, env,
            [scan("s", "G0", 1005, eid, 2, 1006)],
            [issue_event(eid, 990)], "s",
        )
        self.assertEqual(audit(c).verdict, "ACCEPT")

    def test_parse_case_verifies_signatures(self):
        kr = keyring()
        env, eid, _ = ticket(kr)
        doc = {
            "gates": [{"gate_id": "G1", "offset_lo": -2, "offset_hi": 2,
                       "sessions": ["S1"]}],
            "tickets": [env],
            "events": [{"event_id": "e1", "kind": "issue", "at": 990,
                        "commit_seq": 1, "envelope_id": eid}],
            "scans": [{"record_id": "s", "gate_id": "G1", "observed_at": 1005,
                       "envelope_id": eid, "commit_seq": 2, "commit_at": 1006}],
            "candidate": "s",
        }
        self.assertEqual(audit(parse_case(doc, kr)).verdict, "ACCEPT")
        # 篡改信封后必须在解析阶段被 HMAC 拦下
        env["payload"]["window_end"] = 9999
        with self.assertRaises(crypto.CryptoError):
            parse_case(doc, kr)

    def test_bad_commit_seq_duplicate_rejected(self):
        kr = keyring()
        env, eid, _ = ticket(kr)
        doc = {
            "gates": [{"gate_id": "G1", "offset_lo": -2, "offset_hi": 2,
                       "sessions": ["S1"]}],
            "tickets": [env],
            "events": [{"event_id": "e1", "kind": "issue", "at": 990,
                        "commit_seq": 1, "envelope_id": eid}],
            "scans": [{"record_id": "s", "gate_id": "G1", "observed_at": 1005,
                       "envelope_id": eid, "commit_seq": 1, "commit_at": 1006}],
            "candidate": "s",
        }
        from turnpass.model import TurnpassError
        with self.assertRaises(TurnpassError):
            parse_case(doc, kr)


if __name__ == "__main__":
    unittest.main()
