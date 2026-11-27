# -*- coding: utf-8 -*-
"""四份可复现夹具的端到端驱动（纯标准库，直接调用 Ledger/Audit，不开子进程）。

并发夹具 FX4 的"两个独立进程"语义在 tests 里用 subprocess 复现；本脚本
负责把发票、兑付、重放、乱序、作废/兑付争用全部跑一遍并打印确定结论。

运行::

    python -I fixtures\\run_fixtures.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from turnpass import canon  # noqa: E402
from turnpass.audit import audit, parse_case  # noqa: E402
from turnpass.crypto import Keyring  # noqa: E402
from turnpass.ledger import Ledger  # noqa: E402
from turnpass.verify import verify_log  # noqa: E402


def load(name: str):
    with open(os.path.join(HERE, name), "rb") as f:
        return canon.loads(f.read().decode("utf-8"))


def main() -> int:
    kr = Keyring.from_file(os.path.join(HERE, "test-keys.json"))
    gates_doc = load("gates.json")
    gates = gates_doc["gates"]

    # ---- FX2：提交后丢响应（重放原回执） --------------------------------
    fx2 = load("fx2_lost_response.json")
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "fx2.db")
        ledger = Ledger(db, kr)
        issued = ledger.issue(fx2["issue_request"], gates)
        env_id = issued.receipt["payload"]["detail"]["ticket_envelope_id"]
        redeem = dict(fx2["redeem_request"], ticket_envelope_id=env_id)
        first = ledger.redeem(redeem, gates)
        # 模拟响应丢失：客户端只凭稳定请求 ID 原样重试
        replay = ledger.redeem(redeem, gates)
        conflict_req = dict(fx2["redeem_request_conflict"], ticket_envelope_id=env_id)
        try:
            ledger.redeem(conflict_req, gates)
            conflict = None
        except Exception as exc:  # noqa: BLE001 - 夹具需要展示错误对象
            conflict = (exc.code, exc.message)
        ledger.close()
        print("FX2 first   :", first.receipt["payload"]["result"], "replayed=", first.replayed)
        print("FX2 replay  :", replay.receipt["payload"]["result"], "replayed=", replay.replayed,
              "byte-identical=", canon.dumps(first.receipt) == canon.dumps(replay.receipt))
        print("FX2 conflict:", conflict)
        assert first.receipt["payload"]["result"] == "ACCEPTED"
        assert replay.replayed and canon.dumps(first.receipt) == canon.dumps(replay.receipt)
        assert conflict and conflict[0] == "REQUEST_CONFLICT"

    # ---- FX3：乱序到达（审计结论） --------------------------------------
    fx3 = load("fx3_out_of_order.json")
    result = audit(parse_case(fx3, kr))
    print("FX3 audit   :", result.verdict,
          "accept=", result.accept_feasible, "reject=", result.reject_feasible)
    assert result.verdict == "BOTH"

    # ---- FX1：给错时钟但确定拒绝 -----------------------------------------
    fx1 = load("fx1_wrong_clock.json")
    r1 = audit(parse_case(fx1, kr))
    print("FX1 audit   :", r1.verdict, "forcing=", r1.forcing_subset)
    assert r1.verdict == "REJECT"

    # ---- FX4 单机部分：作废与兑付争用，历史回执不消失 ---------------------
    fx4 = load("fx4_concurrent.json")
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "fx4.db")
        ledger = Ledger(db, kr)
        issued = ledger.issue(fx4["issue_request"], gates)
        env_id = issued.receipt["payload"]["detail"]["ticket_envelope_id"]
        r_a = ledger.redeem(
            dict(fx4["redeem_requests"][0], ticket_envelope_id=env_id), gates
        )
        # 已兑付后再作废：回执保留，作废给出明确 REJECTED 但不删历史
        revoke = ledger.revoke(fx4["revoke_request"], gates)
        r_b = ledger.redeem(
            dict(fx4["redeem_requests"][1], ticket_envelope_id=env_id), gates
        )
        log = ledger.export_log()
        ledger.close()
        print("FX4 redeem A:", r_a.receipt["payload"]["result"])
        print("FX4 revoke  :", revoke.receipt["payload"]["result"],
              revoke.receipt["payload"]["reason"])
        print("FX4 redeem B:", r_b.receipt["payload"]["result"], r_b.receipt["payload"]["reason"])
        report = verify_log(log, kr)
        print("FX4 verify  : ok=", report["ok"])
        assert r_a.receipt["payload"]["result"] == "ACCEPTED"
        assert revoke.receipt["payload"]["result"] == "REJECTED"
        assert r_b.receipt["payload"]["result"] == "REJECTED"
        assert report["ok"]

    print("ALL FIXTURE DRIVERS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
