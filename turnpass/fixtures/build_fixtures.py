# -*- coding: utf-8 -*-
"""生成四份可复现演练夹具（假人员、假闸口、公开测试密钥、模拟时钟）。

运行::

    python -I fixtures\build_fixtures.py

产物（全部 UTF-8 JSON）：

* ``test-keys.json``        公开测试 HMAC 密钥（假密钥）；
* ``gates.json``            最多 14 台假闸口，含整数偏移区间与场次；
* ``fx1_wrong_clock.json``  给错时钟但先后确定；
* ``fx2_lost_response.json`` 提交后丢响应（重放原回执）；
* ``fx3_out_of_order.json`` 乱序到达；
* ``fx4_concurrent.json``   同票并发（两个独立进程）；
* ``fx_audit_cases.json``   直接喂给 audit 的手工小案例（ACCEPT/BOTH/REJECT）。

所有时间戳与随机量都由固定种子决定，重复运行字节级一致。
"""

from __future__ import annotations

import base64
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from turnpass import canon, crypto  # noqa: E402
from turnpass.model import envelope_id  # noqa: E402

KID = "test-2026-1"
# 固定假密钥（仅用于离线演练，绝非真实密钥）
FAKE_SECRET = base64.b64encode(b"turnpass-offline-drill-secret-0001").decode("ascii")


def _keyring() -> crypto.Keyring:
    return crypto.Keyring([crypto.Key(kid=KID, secret=base64.b64decode(FAKE_SECRET))])


def _ticket(kr, ticket_id, generation, session, purpose, seq, ws, we, issued_at,
            replaces=None, holder="fake-person-0001"):
    payload = {
        "ticket_id": ticket_id,
        "generation": generation,
        "session": session,
        "purpose": purpose,
        "seq": seq,
        "window_start": ws,
        "window_end": we,
        "issued_at": issued_at,
        "replaces": replaces,
        "holder_id": holder,
    }
    env = crypto.sign_envelope(payload, kr.default)
    return env, envelope_id(env), payload


def _write(name: str, obj) -> None:
    path = os.path.join(HERE, name)
    with open(path, "wb") as f:
        f.write(canon.dump_bytes(obj))
        f.write(b"\n")
    print(f"wrote {path}")


def build() -> None:
    kr = _keyring()
    _write("test-keys.json", {"keys": [
        {"kid": KID, "alg": "HMAC-SHA256", "secret_b64": FAKE_SECRET}
    ]})

    # 14 台闸口：部分偏移区间很大（十亿级），部分区间窄到可锁定结论
    gates = []
    for i in range(1, 15):
        if i <= 4:
            lo, hi = -10**9 + i, 10**9 - i
        elif i <= 9:
            lo, hi = -100, 100
        else:
            # G10..G14：窄区间，用于"给错时钟但结论仍确定"的夹具
            lo, hi = -2, 2
        gates.append({
            "gate_id": f"G{i:02d}",
            "offset_lo": lo,
            "offset_hi": hi,
            "sessions": ["S-ALPHA", "S-BETA"] if i % 2 else ["S-ALPHA"],
        })
    _write("gates.json", {"gates": gates})

    # --- FX1：给错时钟但顺序仍确定 --------------------------------------
    # G10/G11 偏移仅 [-2,2]：observed=1020 => 真实 t∈[1018,1022]，
    # 恒晚于窗口 [1000,1010]，任何解释都拒绝（给错时钟，结论仍确定）。
    env1, id1, p1 = _ticket(kr, "T-FX1", 1, "S-ALPHA", "ENTRY", 1,
                            1000, 1010, issued_at=990)
    fx1 = {
        "scenario": "FX1_WRONG_CLOCK_DETERMINED_ORDER",
        "description": "闸口给错时钟但偏移区间有限，候选真实时间被锁死在窗口外，任何解释都拒绝",
        "gates": gates,
        "tickets": [env1],
        "events": [
            {"event_id": "ev-issue-1", "kind": "issue", "at": 990,
             "commit_seq": 1, "envelope_id": id1}
        ],
        "scans": [
            {"record_id": "fx1-scan-other-gate", "gate_id": "G10", "observed_at": 1020,
             "envelope_id": id1, "commit_seq": 2, "commit_at": 1021},
            {"record_id": "fx1-candidate", "gate_id": "G11", "observed_at": 1020,
             "envelope_id": id1, "commit_seq": 3, "commit_at": 1022},
        ],
        "candidate": "fx1-candidate",
    }
    _write("fx1_wrong_clock.json", fx1)

    # --- FX2：提交后丢响应（账本已落，客户端凭请求 ID 重放） --------------
    env2, id2, _ = _ticket(kr, "T-FX2", 1, "S-ALPHA", "ENTRY", 2,
                           2000, 2020, issued_at=1990)
    fx2 = {
        "scenario": "FX2_LOST_RESPONSE_AFTER_COMMIT",
        "description": "兑付事务已提交但响应丢失；同请求 ID 重试必须逐字节重放原回执",
        "gates": gates,
        "issue_request": {
            "request_id": "req-fx2-issue",
            "ticket": {
                "ticket_id": "T-FX2", "session": "S-ALPHA", "purpose": "ENTRY",
                "seq": 2, "window_start": 2000, "window_end": 2020,
                "issued_at": 1990, "holder_id": "fake-person-0002",
            },
        },
        "redeem_request": {
            "request_id": "req-fx2-redeem",
            "ticket_envelope_id": id2,
            "gate_id": "G10",
            "observed_at": 2005,
            "commit_at": 2006,
        },
        "redeem_request_conflict": {
            "request_id": "req-fx2-redeem",
            "ticket_envelope_id": id2,
            "gate_id": "G10",
            "observed_at": 2007,
            "commit_at": 2006,
        },
    }
    _write("fx2_lost_response.json", fx2)

    # --- FX3：乱序到达 ---------------------------------------------------
    # 现场先扫 A 后扫 B，但 B 的提交序更小（投递乱序）；
    # 提交序规则与真实时间先后必须都能解释。
    env3, id3, _ = _ticket(kr, "T-FX3", 1, "S-ALPHA", "ENTRY", 3,
                           3000, 3030, issued_at=2990)
    fx3 = {
        "scenario": "FX3_OUT_OF_ORDER_DELIVERY",
        "description": "B 先被后台收到、A 后到；同信封只能接受一次，审计给出 BOTH/确定结论",
        "gates": gates,
        "tickets": [env3],
        "events": [
            {"event_id": "ev-issue-3", "kind": "issue", "at": 2990,
             "commit_seq": 1, "envelope_id": id3}
        ],
        "scans": [
            # G10/G11 偏移都是 [-5,5]，读数相差 2，真实时间先后存在解释空间
            {"record_id": "fx3-A-later-commit", "gate_id": "G10",
             "observed_at": 3012, "envelope_id": id3, "commit_seq": 3, "commit_at": 3013},
            {"record_id": "fx3-B-earlier-commit", "gate_id": "G11",
             "observed_at": 3010, "envelope_id": id3, "commit_seq": 2, "commit_at": 3011},
        ],
        "candidate": "fx3-A-later-commit",
    }
    _write("fx3_out_of_order.json", fx3)

    # --- FX4：同票并发（供两个独立进程使用） ------------------------------
    env4, id4, _ = _ticket(kr, "T-FX4", 1, "S-ALPHA", "ENTRY", 4,
                           4000, 4030, issued_at=3990)
    fx4 = {
        "scenario": "FX4_CONCURRENT_REDEEM_TWO_PROCESSES",
        "description": "两个独立进程同时兑付同一信封，SQLite IMMEDIATE 锁给出确定先后",
        "gates": gates,
        "issue_request": {
            "request_id": "req-fx4-issue",
            "ticket": {
                "ticket_id": "T-FX4", "session": "S-ALPHA", "purpose": "ENTRY",
                "seq": 4, "window_start": 4000, "window_end": 4030,
                "issued_at": 3990, "holder_id": "fake-person-0004",
            },
        },
        "redeem_requests": [
            {"request_id": "req-fx4-redeem-1", "ticket_envelope_id": id4,
             "gate_id": "G10", "observed_at": 4010, "commit_at": 4011},
            {"request_id": "req-fx4-redeem-2", "ticket_envelope_id": id4,
             "gate_id": "G11", "observed_at": 4010, "commit_at": 4011},
        ],
        "revoke_request": {
            "request_id": "req-fx4-revoke", "ticket_id": "T-FX4", "revoked_at": 4020
        },
    }
    _write("fx4_concurrent.json", fx4)

    # --- 手工审计小案例：ACCEPT / BOTH / REJECT 各一 -----------------------
    env5, id5, _ = _ticket(kr, "T-AUD", 1, "S-ALPHA", "ENTRY", 5,
                           5000, 5010, issued_at=4990)
    audit_cases = {
        "scenario": "AUDIT_SMOKE_CASES",
        "gates": [g for g in gates if g["gate_id"] in ("G10", "G11")],
        "tickets": [env5],
        "events": [
            {"event_id": "ev-issue-5", "kind": "issue", "at": 4990,
             "commit_seq": 1, "envelope_id": id5}
        ],
        "cases": [
            {
                "name": "accept_locked",
                # observed=5005，偏移 [-5,5] => t∈[5000,5010]，恒在窗口
                "candidate_scan": {
                    "record_id": "acc-1", "gate_id": "G10", "observed_at": 5005,
                    "envelope_id": id5, "commit_seq": 2, "commit_at": 5006},
            },
            {
                "name": "both_ambiguous",
                # 两台闸口同读数 5005，真实时间各自可在 [5000,5010]，谁早都有可能
                "candidate_scan": {
                    "record_id": "both-2", "gate_id": "G11", "observed_at": 5005,
                    "envelope_id": id5, "commit_seq": 3, "commit_at": 5006},
                "extra_scans": [
                    {"record_id": "both-1", "gate_id": "G10", "observed_at": 5005,
                     "envelope_id": id5, "commit_seq": 2, "commit_at": 5006}],
            },
            {
                "name": "reject_window",
                # observed=5020 => t∈[5015,5025]，恒晚于窗口
                "candidate_scan": {
                    "record_id": "rej-1", "gate_id": "G10", "observed_at": 5020,
                    "envelope_id": id5, "commit_seq": 2, "commit_at": 5021},
            },
        ],
    }
    _write("fx_audit_cases.json", audit_cases)


if __name__ == "__main__":
    build()
