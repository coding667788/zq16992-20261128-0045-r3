# -*- coding: utf-8 -*-
"""SQLite 账本测试：单写事务、幂等重放、改期/作废、并发争用、verify 重建。"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from turnpass import canon, crypto
from turnpass.crypto import Keyring
from turnpass.ledger import Ledger
from turnpass.model import TurnpassError, envelope_id
from turnpass.verify import verify_log

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = os.path.join(ROOT, "run.py")


def kr():
    return Keyring([crypto.Key("test", b"unit-test-secret")])


GATES = [
    {"gate_id": "G1", "offset_lo": -2, "offset_hi": 2, "sessions": ["S1"]},
    {"gate_id": "G2", "offset_lo": -2, "offset_hi": 2, "sessions": ["S1"]},
]


def issue_req(rid="r-issue", ticket_id="T1", ws=1000, we=1010, issued=990):
    return {
        "request_id": rid,
        "ticket": {
            "ticket_id": ticket_id, "session": "S1", "purpose": "ENTRY",
            "seq": 1, "window_start": ws, "window_end": we,
            "issued_at": issued, "holder_id": "fake-1",
        },
    }


class LedgerTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "test.db")
        self.kr = kr()
        self.ledger = Ledger(self.db, self.kr)

    def tearDown(self):
        self.ledger.close()
        self.tmp.cleanup()

    def issue(self, **kw):
        res = self.ledger.issue(issue_req(**kw), GATES)
        env = res.receipt["payload"]["detail"]["ticket_envelope"]
        return res, env, envelope_id(env)

    def redeem(self, env_id, rid, gate="G1", obs=1005, at=1006):
        return self.ledger.redeem(
            {
                "request_id": rid, "ticket_envelope_id": env_id,
                "gate_id": gate, "observed_at": obs, "commit_at": at,
            },
            GATES,
        )


class TestIssueAndIdempotency(LedgerTestBase):
    def test_issue_then_replay_byte_identical(self):
        req = issue_req()
        first = self.ledger.issue(req, GATES)
        replay = self.ledger.issue(canon.loads(canon.dumps(req)), GATES)
        self.assertFalse(first.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(canon.dumps(first.receipt), canon.dumps(replay.receipt))

    def test_same_id_different_content_conflicts(self):
        self.ledger.issue(issue_req(rid="X", ticket_id="T1"), GATES)
        with self.assertRaises(TurnpassError) as ctx:
            self.ledger.issue(issue_req(rid="X", ticket_id="T2"), GATES)
        self.assertEqual(ctx.exception.code, "REQUEST_CONFLICT")
        self.assertIsNotNone(ctx.exception.conflict)

    def test_duplicate_ticket_id_rejected(self):
        self.issue(ticket_id="DUP")
        with self.assertRaises(TurnpassError) as ctx:
            self.ledger.issue(issue_req(rid="other", ticket_id="DUP"), GATES)
        self.assertEqual(ctx.exception.code, "TICKET_EXISTS")


class TestRedeemSemantics(LedgerTestBase):
    def test_accept_then_reject_double_spend(self):
        _, env, eid = self.issue()
        r1 = self.redeem(eid, "redeem-1")
        r2 = self.redeem(eid, "redeem-2")
        self.assertEqual(r1.receipt["payload"]["result"], "ACCEPTED")
        self.assertEqual(r2.receipt["payload"]["result"], "REJECTED")
        self.assertEqual(r2.receipt["payload"]["reason"], "TICKET_ALREADY_REDEEMED")

    def test_rejected_redeem_is_persisted_and_replays_same(self):
        _, env, eid = self.issue()
        self.redeem(eid, "redeem-1")
        r2 = self.redeem(eid, "redeem-2")
        r2_replay = self.redeem(eid, "redeem-2")
        self.assertTrue(r2_replay.replayed)
        self.assertEqual(canon.dumps(r2.receipt), canon.dumps(r2_replay.receipt))

    def test_out_of_window_rejected(self):
        _, env, eid = self.issue()
        r = self.redeem(eid, "late", gate="G1", obs=1020, at=1021)
        self.assertEqual(r.receipt["payload"]["result"], "REJECTED")

    def test_session_mismatch_hard_reject(self):
        _, env, eid = self.issue()
        # GX 已注册但受理其它场次：请求有效，结论必须是 REJECTED 回执而非进程错误
        gates = GATES + [
            {"gate_id": "GX", "offset_lo": -2, "offset_hi": 2,
             "sessions": ["OTHER"]}
        ]
        result = self.ledger.redeem(
            {"request_id": "sess-x", "ticket_envelope_id": eid, "gate_id": "GX",
             "observed_at": 1005, "commit_at": 1006},
            gates,
        )
        self.assertEqual(result.receipt["payload"]["result"], "REJECTED")
        self.assertEqual(result.receipt["payload"]["reason"], "SESSION_MISMATCH")
        # 该拒绝回执同样幂等可重放
        replay = self.ledger.redeem(
            {"request_id": "sess-x", "ticket_envelope_id": eid, "gate_id": "GX",
             "observed_at": 1005, "commit_at": 1006},
            gates,
        )
        self.assertTrue(replay.replayed)

    def test_unknown_gate_is_error_not_silent(self):
        _, _, eid = self.issue()
        with self.assertRaises(TurnpassError) as ctx:
            self.ledger.redeem(
                {"request_id": "x", "ticket_envelope_id": eid, "gate_id": "NOPE",
                 "observed_at": 1005, "commit_at": 1006},
                GATES,
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_GATE")


class TestRescheduleRevoke(LedgerTestBase):
    def test_reschedule_chains_and_old_window_rejected(self):
        _, env1, id1 = self.issue()
        res = self.ledger.reschedule(
            {
                "request_id": "rs-1", "ticket_id": "T1", "replaces": id1,
                "new_window_start": 2000, "new_window_end": 2010,
                "issued_at": 1500,
            },
            GATES,
        )
        self.assertEqual(res.receipt["payload"]["result"], "ACCEPTED")
        new_env = res.receipt["payload"]["detail"]["ticket_envelope"]
        new_id = envelope_id(new_env)
        # 旧信封不再能兑付
        old = self.redeem(id1, "old-redeem", obs=1600, at=1601)
        self.assertEqual(old.receipt["payload"]["result"], "REJECTED")
        # 新信封在新窗口可兑付
        good = self.redeem(new_id, "new-redeem", obs=2005, at=2006)
        self.assertEqual(good.receipt["payload"]["result"], "ACCEPTED")

    def test_revoke_keeps_redeemed_history(self):
        _, env, eid = self.issue()
        accepted = self.redeem(eid, "redeem-1")
        self.assertEqual(accepted.receipt["payload"]["result"], "ACCEPTED")
        revoke = self.ledger.revoke(
            {"request_id": "rev-1", "ticket_id": "T1", "revoked_at": 1008}, GATES
        )
        self.assertEqual(revoke.receipt["payload"]["result"], "REJECTED")
        self.assertEqual(revoke.receipt["payload"]["reason"],
                         "ALREADY_REDEEMED_RECEIPT_KEPT")
        # 历史兑付回执仍然可按请求 ID 重放
        replay = self.redeem(eid, "redeem-1")
        self.assertEqual(canon.dumps(accepted.receipt), canon.dumps(replay.receipt))

    def test_revoke_blocks_subsequent_redeem(self):
        _, env, eid = self.issue()
        self.ledger.revoke(
            {"request_id": "rev-1", "ticket_id": "T1", "revoked_at": 1002}, GATES
        )
        r = self.redeem(eid, "redeem-late", obs=1005, at=1006)
        self.assertEqual(r.receipt["payload"]["result"], "REJECTED")


class TestVerifyRebuild(LedgerTestBase):
    def test_export_and_verify_roundtrip(self):
        _, env, eid = self.issue()
        self.redeem(eid, "redeem-1")
        self.ledger.revoke(
            {"request_id": "rev-1", "ticket_id": "T1", "revoked_at": 1008}, GATES
        )
        log = self.ledger.export_log()
        report = verify_log(log, self.kr)
        self.assertTrue(report["ok"], report["errors"])

    def test_verify_detects_tampered_ticket(self):
        _, env, eid = self.issue()
        self.redeem(eid, "redeem-1")
        log = self.ledger.export_log()
        # 偷换窗口（旧窗口重用攻击）
        log["tickets"][0]["payload"]["window_end"] = 9999
        report = verify_log(log, self.kr)
        self.assertFalse(report["ok"])

    def test_verify_detects_tampered_receipt(self):
        _, env, eid = self.issue()
        self.redeem(eid, "redeem-1")
        log = self.ledger.export_log()
        log["requests"][0]["receipt_envelope"]["sig"] = "0" * 64
        report = verify_log(log, self.kr)
        self.assertFalse(report["ok"])


@unittest.skipUnless(os.path.exists(RUNNER), "需要 run.py 子进程入口")
class TestConcurrentProcesses(unittest.TestCase):
    """两个独立进程同时兑同一张票：SQLite IMMEDIATE 锁给出确定先后。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "conc.db")
        self.keyfile = os.path.join(self.tmp.name, "keys.json")
        self.gatefile = os.path.join(self.tmp.name, "gates.json")
        self.kr = kr()
        with open(self.keyfile, "wb") as f:
            import base64
            f.write(canon.dump_bytes({
                "keys": [{"kid": "test", "alg": "HMAC-SHA256",
                          "secret_b64": base64.b64encode(b"unit-test-secret").decode()}]
            }))
        with open(self.gatefile, "wb") as f:
            f.write(canon.dump_bytes({"gates": GATES}))
        ledger = Ledger(self.db, self.kr)
        res = ledger.issue(issue_req(ticket_id="CONC"), GATES)
        self.env_id = res.receipt["payload"]["detail"]["ticket_envelope_id"]
        ledger.close()

    def tearDown(self):
        self.tmp.cleanup()

    def _redeem_proc(self, rid):
        req = {
            "request_id": rid, "ticket_envelope_id": self.env_id,
            "gate_id": "G1", "observed_at": 1005, "commit_at": 1006,
        }
        cmd = [
            sys.executable, "-I", RUNNER, "redeem",
            "--db", self.db, "--key-file", self.keyfile,
            "--gates", self.gatefile,
        ]
        return subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ), canon.dump_bytes(req)

    def test_two_processes_one_accepted_one_rejected(self):
        p1, body1 = self._redeem_proc("proc-1")
        p2, body2 = self._redeem_proc("proc-2")
        out1, err1 = p1.communicate(body1)
        out2, err2 = p2.communicate(body2)
        self.assertEqual(p1.returncode, 0, err1.decode("utf-8", "replace"))
        self.assertEqual(p2.returncode, 0, err2.decode("utf-8", "replace"))
        r1 = canon.loads(out1.decode("utf-8"))["receipt"]["payload"]["result"]
        r2 = canon.loads(out2.decode("utf-8"))["receipt"]["payload"]["result"]
        self.assertEqual(sorted([r1, r2]), ["ACCEPTED", "REJECTED"])

        # 两个进程各自重放都拿回原回执，结论稳定
        p1b, body1b = self._redeem_proc("proc-1")
        out1b, _ = p1b.communicate(body1b)
        replay1 = canon.loads(out1b.decode("utf-8"))
        self.assertTrue(replay1["replayed"])
        self.assertEqual(replay1["receipt"]["payload"]["result"], r1)

    def _revoke_proc(self, rid):
        req = {"request_id": rid, "ticket_id": "CONC", "revoked_at": 1008}
        cmd = [
            sys.executable, "-I", RUNNER, "revoke",
            "--db", self.db, "--key-file", self.keyfile,
            "--gates", self.gatefile,
        ]
        return subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ), canon.dump_bytes(req)

    def test_revoke_vs_redeem_race_has_legal_order(self):
        """作废与兑付争用：两种提交先后都给出可审计的确定、稳定结论。"""
        # 进程 A 兑付，进程 B 同时作废
        p_r, body_r = self._redeem_proc("race-redeem")
        p_v, body_v = self._revoke_proc("race-revoke")
        out_r, err_r = p_r.communicate(body_r)
        out_v, err_v = p_v.communicate(body_v)
        self.assertEqual(p_r.returncode, 0, err_r.decode("utf-8", "replace"))
        self.assertEqual(p_v.returncode, 0, err_v.decode("utf-8", "replace"))
        redeem_result = canon.loads(out_r.decode("utf-8"))["receipt"]["payload"]["result"]
        revoke = canon.loads(out_v.decode("utf-8"))["receipt"]["payload"]
        # 无论锁先后如何，两者各自重放都稳定，且结果组合合法
        self.assertIn(redeem_result, ("ACCEPTED", "REJECTED"))
        self.assertIn(revoke["result"], ("ACCEPTED", "REJECTED"))
        if redeem_result == "ACCEPTED":
            # 兑付先得锁 => 后到的作废不能抹掉已接受回执
            self.assertEqual(revoke["result"], "REJECTED")
            self.assertEqual(revoke["reason"], "ALREADY_REDEEMED_RECEIPT_KEPT")
        # 重放稳定性
        p_r2, body_r2 = self._redeem_proc("race-redeem")
        out_r2, _ = p_r2.communicate(body_r2)
        self.assertEqual(
            canon.loads(out_r2.decode("utf-8"))["receipt"]["payload"]["result"],
            redeem_result,
        )


if __name__ == "__main__":
    unittest.main()
