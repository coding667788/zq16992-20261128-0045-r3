# -*- coding: utf-8 -*-
"""SQLite 本地模拟账本。

所有写操作（issue / reschedule / revoke / redeem）都在**一个**
``BEGIN IMMEDIATE`` 事务内完成：两个独立进程并发提交时，SQLite 的文件锁
把事务严格串行化，后到者在同一把锁上等待，最终形成可审计的先后。

幂等规则：

* ``(request_id, op)`` 唯一；同请求同内容（request_hash 一致）重放原回执；
* 同请求异内容返回 ``REQUEST_CONFLICT``，并附历史指纹，账本不改动；
* 被拒绝的兑付同样落回执，重复扫描拿到的结论永远一致。

账本只使用请求里携带的模拟整数时间，从不读取系统时钟。
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass

from . import canon, crypto
from .audit import AuditCase, audit as run_audit
from .model import (
    BackendEvent,
    GateSpec,
    ScanRecord,
    TICKET_FIELDS,
    TurnpassError,
    envelope_id,
    make_receipt_id,
    validate_gate,
    validate_ticket_payload,
)

__all__ = ["Ledger", "LedgerResult", "SCHEMA_VERSION"]

SCHEMA_VERSION = 1


@dataclass
class LedgerResult:
    receipt: dict
    replayed: bool

    def to_dict(self) -> dict:
        return {"replayed": self.replayed, "receipt": self.receipt}


class Ledger:
    def __init__(self, path: str, keyring: crypto.Keyring):
        self.path = os.fspath(path)
        self.keyring = keyring
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(
            self.path, timeout=30.0, isolation_level=None, check_same_thread=False
        )
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA foreign_keys=ON")
        # WAL 让两个进程的读不互相阻塞，写仍由 IMMEDIATE 锁串行
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Ledger":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- 初始化 -------------------------------------------------------------

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta(
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS gates(
                gate_id TEXT PRIMARY KEY,
                offset_lo INTEGER NOT NULL,
                offset_hi INTEGER NOT NULL,
                sessions_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tickets(
                envelope_id TEXT PRIMARY KEY,
                ticket_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                state TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                replaces TEXT REFERENCES tickets(envelope_id),
                issued_at INTEGER NOT NULL,
                UNIQUE(ticket_id, generation)
            );
            CREATE TABLE IF NOT EXISTS requests(
                request_id TEXT NOT NULL,
                op TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                receipt_envelope_json TEXT NOT NULL,
                created_commit_seq INTEGER NOT NULL,
                PRIMARY KEY(request_id, op)
            );
            CREATE TABLE IF NOT EXISTS ledger_events(
                event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                commit_seq INTEGER NOT NULL UNIQUE,
                kind TEXT NOT NULL,
                at INTEGER NOT NULL,
                envelope_id TEXT,
                scan_record_id TEXT,
                request_id TEXT,
                detail_json TEXT NOT NULL
            );
            """
        )
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)",
            (str(SCHEMA_VERSION),),
        )

    def sync_gates(self, gates: list[dict]) -> None:
        """同步夹具闸口注册表（幂等；已存在闸口的参数不可更改）。"""
        for raw in gates:
            g = validate_gate(raw)
            row = self.conn.execute(
                "SELECT offset_lo,offset_hi,sessions_json FROM gates WHERE gate_id=?",
                (g["gate_id"],),
            ).fetchone()
            sessions = canon.dumps(sorted(g["sessions"]))
            if row is None:
                self.conn.execute(
                    "INSERT INTO gates(gate_id,offset_lo,offset_hi,sessions_json)"
                    " VALUES(?,?,?,?)",
                    (g["gate_id"], g["offset_lo"], g["offset_hi"], sessions),
                )
            elif (
                row["offset_lo"] != g["offset_lo"]
                or row["offset_hi"] != g["offset_hi"]
                or row["sessions_json"] != sessions
            ):
                raise TurnpassError(
                    "GATE_CONFLICT", f"闸口 {g['gate_id']} 的注册参数与账本不一致"
                )

    # -- 通用事务与幂等 ------------------------------------------------------

    def _next_commit_seq(self) -> int:
        row = self.conn.execute("SELECT COALESCE(MAX(commit_seq),0)+1 AS n FROM ledger_events").fetchone()
        return int(row["n"])

    def _begin(self) -> None:
        # IMMEDIATE：立刻拿写锁，把并发写事务在入口处排成确定队列
        self.conn.execute("BEGIN IMMEDIATE")

    def _commit(self) -> None:
        self.conn.execute("COMMIT")

    def _rollback(self) -> None:
        self.conn.execute("ROLLBACK")

    def _replay_or_conflict(self, request_id: str, op: str, request_hash: str):
        row = self.conn.execute(
            "SELECT request_hash,receipt_envelope_json FROM requests"
            " WHERE request_id=? AND op=?",
            (request_id, op),
        ).fetchone()
        if row is None:
            return None
        if row["request_hash"] != request_hash:
            raise TurnpassError(
                "REQUEST_CONFLICT",
                f"请求 ID {request_id} 已用于不同内容的 {op} 请求",
                conflict={
                    "stored_request_hash": row["request_hash"],
                    "incoming_request_hash": request_hash,
                },
            )
        stored = canon.loads(row["receipt_envelope_json"])
        return LedgerResult(receipt=stored, replayed=True)

    def _store_request(
        self, request_id: str, op: str, req_hash: str, receipt: dict, commit_seq: int
    ) -> None:
        self.conn.execute(
            "INSERT INTO requests(request_id,op,request_hash,receipt_envelope_json,"
            "created_commit_seq) VALUES(?,?,?,?,?)",
            (request_id, op, req_hash, canon.dumps(receipt), commit_seq),
        )

    def _receipt(
        self,
        op: str,
        request_id: str,
        result: str,
        reason: str | None,
        commit_seq: int,
        detail: dict,
    ) -> dict:
        payload = {
            "receipt_id": make_receipt_id(request_id, op),
            "op": op,
            "request_id": request_id,
            "result": result,
            "reason": reason,
            "commit_seq": commit_seq,
            "detail": detail,
        }
        return crypto.sign_envelope(payload, self.keyring.default)

    # -- 写操作 -------------------------------------------------------------

    def issue(self, request: dict, gates: list[dict]) -> LedgerResult:
        self._validate_request(request, "issue", ("request_id", "ticket"))
        req_hash = crypto.request_hash(request)
        self._begin()
        try:
            self.sync_gates(gates)
            replayed = self._replay_or_conflict(request["request_id"], "issue", req_hash)
            if replayed is not None:
                self._commit()
                return replayed
            commit_seq = self._next_commit_seq()
            ticket_req = request["ticket"]
            self._validate_ticket_request(ticket_req, expect_generation=1)
            ticket_id = ticket_req["ticket_id"]
            exists = self.conn.execute(
                "SELECT 1 FROM tickets WHERE ticket_id=?", (ticket_id,)
            ).fetchone()
            if exists is not None:
                raise TurnpassError("TICKET_EXISTS", f"票据 {ticket_id} 已存在")
            payload = self._ticket_payload(ticket_req, generation=1, replaces=None)
            envelope = crypto.sign_envelope(payload, self.keyring.default)
            env_id = envelope_id(envelope)
            self._insert_ticket(envelope, env_id, payload, state="ACTIVE", replaces=None)
            self._append_event(
                commit_seq, "issue", payload["issued_at"], env_id, None,
                request["request_id"], {"ticket_id": ticket_id},
            )
            receipt = self._receipt(
                "issue", request["request_id"], "ACCEPTED", None, commit_seq,
                {"ticket_envelope_id": env_id, "ticket_envelope": envelope},
            )
            self._store_request(request["request_id"], "issue", req_hash, receipt, commit_seq)
            self._commit()
            return LedgerResult(receipt, replayed=False)
        except Exception:
            self._rollback()
            raise

    def reschedule(self, request: dict, gates: list[dict]) -> LedgerResult:
        self._validate_request(
            request, "reschedule",
            ("request_id", "ticket_id", "replaces", "new_window_start",
             "new_window_end", "issued_at"),
        )
        req_hash = crypto.request_hash(request)
        self._begin()
        try:
            self.sync_gates(gates)
            replayed = self._replay_or_conflict(request["request_id"], "reschedule", req_hash)
            if replayed is not None:
                self._commit()
                return replayed
            commit_seq = self._next_commit_seq()
            parent = self._load_envelope(request["replaces"])
            parent_payload = canon.loads(parent["payload_json"])
            if parent_payload["ticket_id"] != request["ticket_id"]:
                raise TurnpassError("BAD_PAYLOAD", "ticket_id 与前版票据不一致")
            if parent["state"] in ("REVOKED", "REDEEMED"):
                raise TurnpassError(
                    "TICKET_NOT_ACTIVE",
                    f"前版票据状态为 {parent['state']}，不能改期",
                )
            new_generation = int(parent["generation"]) + 1
            ticket_req = {
                "ticket_id": parent_payload["ticket_id"],
                "session": parent_payload["session"],
                "purpose": parent_payload["purpose"],
                "seq": parent_payload["seq"],
                "holder_id": parent_payload["holder_id"],
                "window_start": request["new_window_start"],
                "window_end": request["new_window_end"],
                "issued_at": request["issued_at"],
            }
            self._validate_ticket_request(ticket_req, expect_generation=new_generation)
            payload = self._ticket_payload(
                ticket_req, generation=new_generation, replaces=request["replaces"]
            )
            envelope = crypto.sign_envelope(payload, self.keyring.default)
            env_id = envelope_id(envelope)
            dup = self.conn.execute(
                "SELECT 1 FROM tickets WHERE envelope_id=?", (env_id,)
            ).fetchone()
            if dup is not None:
                raise TurnpassError("TICKET_EXISTS", "该改期内容已签发过")
            self._insert_ticket(
                envelope, env_id, payload, state="ACTIVE", replaces=request["replaces"]
            )
            self.conn.execute(
                "UPDATE tickets SET state='SUPERSEDED' WHERE envelope_id=?",
                (request["replaces"],),
            )
            self._append_event(
                commit_seq, "reschedule", payload["issued_at"], env_id,
                request["replaces"], request["request_id"],
                {"ticket_id": payload["ticket_id"], "generation": new_generation},
            )
            receipt = self._receipt(
                "reschedule", request["request_id"], "ACCEPTED", None, commit_seq,
                {
                    "ticket_envelope_id": env_id,
                    "ticket_envelope": envelope,
                    "replaces": request["replaces"],
                },
            )
            self._store_request(
                request["request_id"], "reschedule", req_hash, receipt, commit_seq
            )
            self._commit()
            return LedgerResult(receipt, replayed=False)
        except Exception:
            self._rollback()
            raise

    def revoke(self, request: dict, gates: list[dict]) -> LedgerResult:
        self._validate_request(
            request, "revoke", ("request_id", "ticket_id", "revoked_at")
        )
        req_hash = crypto.request_hash(request)
        self._begin()
        try:
            self.sync_gates(gates)
            replayed = self._replay_or_conflict(request["request_id"], "revoke", req_hash)
            if replayed is not None:
                self._commit()
                return replayed
            commit_seq = self._next_commit_seq()
            latest = self._latest_ticket(request["ticket_id"])
            if latest is None:
                raise TurnpassError("UNKNOWN_TICKET", f"未知票据 {request['ticket_id']}")
            already_redeemed = latest["state"] == "REDEEMED"
            if latest["state"] == "ACTIVE":
                self.conn.execute(
                    "UPDATE tickets SET state='REVOKED' WHERE envelope_id=?",
                    (latest["envelope_id"],),
                )
                new_state = "REVOKED"
            else:
                # SUPERSEDED / REVOKED / REDEEMED：历史回执一律保留，
                # 已兑付的回执绝不因作废而消失
                new_state = latest["state"]
            self._append_event(
                commit_seq, "revoke", request["revoked_at"],
                latest["envelope_id"], None, request["request_id"],
                {"ticket_id": request["ticket_id"], "already_redeemed": already_redeemed},
            )
            result = "REJECTED" if already_redeemed else "ACCEPTED"
            reason = "ALREADY_REDEEMED_RECEIPT_KEPT" if already_redeemed else None
            receipt = self._receipt(
                "revoke", request["request_id"], result, reason, commit_seq,
                {
                    "ticket_id": request["ticket_id"],
                    "envelope_id": latest["envelope_id"],
                    "state_after": new_state,
                },
            )
            self._store_request(
                request["request_id"], "revoke", req_hash, receipt, commit_seq
            )
            self._commit()
            return LedgerResult(receipt, replayed=False)
        except Exception:
            self._rollback()
            raise

    def redeem(self, request: dict, gates: list[dict]) -> LedgerResult:
        self._validate_request(
            request, "redeem",
            ("request_id", "ticket_envelope_id", "gate_id",
             "observed_at", "commit_at"),
        )
        req_hash = crypto.request_hash(request)
        self._begin()
        try:
            self.sync_gates(gates)
            replayed = self._replay_or_conflict(request["request_id"], "redeem", req_hash)
            if replayed is not None:
                self._commit()
                return replayed
            commit_seq = self._next_commit_seq()
            ticket_row = self._load_envelope(request["ticket_envelope_id"])
            payload = canon.loads(ticket_row["payload_json"])
            gate_row = self.conn.execute(
                "SELECT offset_lo,offset_hi,sessions_json FROM gates WHERE gate_id=?",
                (request["gate_id"],),
            ).fetchone()
            if gate_row is None:
                raise TurnpassError("UNKNOWN_GATE", f"未知闸口 {request['gate_id']}")

            reason = self._redeem_hard_reason(
                ticket_row, payload, gate_row, request, commit_seq
            )
            if reason is None:
                reason = self._audit_redeem_reason(request, gates, commit_seq)

            accepted = reason is None
            if accepted:
                self.conn.execute(
                    "UPDATE tickets SET state='REDEEMED' WHERE envelope_id=?",
                    (request["ticket_envelope_id"],),
                )
            self._append_event(
                commit_seq, "redeem", request["commit_at"],
                request["ticket_envelope_id"], request["request_id"],
                request["request_id"],
                {
                    "gate_id": request["gate_id"],
                    "observed_at": request["observed_at"],
                    "accepted": accepted,
                    "reason": reason,
                },
            )
            receipt = self._receipt(
                "redeem", request["request_id"],
                "ACCEPTED" if accepted else "REJECTED", reason, commit_seq,
                {
                    "ticket_envelope_id": request["ticket_envelope_id"],
                    "gate_id": request["gate_id"],
                    "observed_at": request["observed_at"],
                    "commit_at": request["commit_at"],
                    "window": [payload["window_start"], payload["window_end"]],
                    "session": payload["session"],
                    "generation": payload["generation"],
                },
            )
            self._store_request(
                request["request_id"], "redeem", req_hash, receipt, commit_seq
            )
            self._commit()
            return LedgerResult(receipt, replayed=False)
        except Exception:
            self._rollback()
            raise

    def _redeem_hard_reason(
        self, ticket_row, payload, gate_row, request: dict, commit_seq: int
    ) -> str | None:
        sessions = canon.loads(gate_row["sessions_json"])
        if payload["session"] not in sessions:
            return "SESSION_MISMATCH"
        if ticket_row["state"] == "REVOKED":
            return "TICKET_REVOKED"
        if ticket_row["state"] == "SUPERSEDED":
            return "TICKET_SUPERSEDED_OLD_WINDOW"
        if ticket_row["state"] == "REDEEMED":
            return "TICKET_ALREADY_REDEEMED"
        issue_seq_row = self.conn.execute(
            "SELECT MIN(commit_seq) AS s FROM ledger_events"
            " WHERE envelope_id=? AND kind IN('issue','reschedule')",
            (request["ticket_envelope_id"],),
        ).fetchone()
        if commit_seq <= int(issue_seq_row["s"]):
            return "COMMIT_BEFORE_ISSUE"
        revoke_row = self.conn.execute(
            "SELECT 1 FROM ledger_events ev JOIN tickets t ON t.envelope_id=ev.envelope_id"
            " WHERE ev.kind='revoke' AND t.ticket_id=? AND ev.commit_seq<?",
            (payload["ticket_id"], commit_seq),
        ).fetchone()
        if revoke_row is not None:
            return "REVOKE_KNOWN_AT_COMMIT"
        return None

    def _audit_redeem_reason(
        self, request: dict, gates: list[dict], commit_seq: int
    ) -> str | None:
        """把账本历史重建为 AuditCase，交由同一套审计引擎解释候选兑付。

        账本以提交序作为最终裁决：若所有解释一致拒绝则拒绝；存在接受
        解释（含 BOTH 歧义）时，先抢到写锁的本次事务接受。
        """
        case = self._build_case(request, gates, commit_seq)
        result = run_audit(case)
        if result.verdict in ("REJECT", "INCONSISTENT_CASE"):
            if result.hard_reject:
                return result.hard_reject.split("：")[0]
            return "NO_ACCEPTING_INTERPRETATION"
        return None

    def _build_case(self, request: dict, gates: list[dict], commit_seq: int) -> AuditCase:
        gate_specs = {
            g["gate_id"]: GateSpec(
                gate_id=g["gate_id"],
                offset_lo=g["offset_lo"],
                offset_hi=g["offset_hi"],
                sessions=frozenset(g["sessions"]),
            )
            for g in gates
        }
        tickets: dict[str, dict] = {}
        payloads: dict[str, dict] = {}
        for row in self.conn.execute("SELECT envelope_json FROM tickets"):
            env = canon.loads(row["envelope_json"])
            env_id = envelope_id(env)
            tickets[env_id] = env
            payloads[env_id] = crypto.verify_envelope(env, self.keyring)

        events: list[BackendEvent] = []
        prior_scans: list[ScanRecord] = []
        for row in self.conn.execute(
            "SELECT * FROM ledger_events ORDER BY commit_seq"
        ):
            detail = canon.loads(row["detail_json"])
            if row["kind"] in ("issue", "reschedule", "revoke"):
                env_id = row["envelope_id"]
                events.append(
                    BackendEvent(
                        event_id=f"ev{row['commit_seq']}",
                        kind=row["kind"],
                        at=row["at"],
                        envelope_id=env_id,
                        commit_seq=row["commit_seq"],
                        replaces=payloads[env_id].get("replaces"),
                        ticket_id=detail["ticket_id"],
                    )
                )
            elif row["kind"] == "redeem":
                prior_scans.append(
                    ScanRecord(
                        record_id=row["scan_record_id"],
                        gate_id=detail["gate_id"],
                        observed_at=detail["observed_at"],
                        envelope_id=row["envelope_id"],
                        commit_seq=row["commit_seq"],
                        commit_at=row["at"],
                    )
                )
        candidate_id = request["request_id"]
        prior_scans.append(
            ScanRecord(
                record_id=candidate_id,
                gate_id=request["gate_id"],
                observed_at=request["observed_at"],
                envelope_id=request["ticket_envelope_id"],
                commit_seq=commit_seq,
                commit_at=request["commit_at"],
            )
        )
        return AuditCase(
            gates=gate_specs,
            tickets=tickets,
            scans=prior_scans,
            events=events,
            candidate=candidate_id,
            extras={"payloads": payloads},
        )

    # -- 导出与查询 ----------------------------------------------------------

    def export_log(self) -> dict:
        """导出 verify LOG 所需的完整账本包（不依赖数据库即可复算）。"""
        gates = [
            {
                "gate_id": r["gate_id"],
                "offset_lo": r["offset_lo"],
                "offset_hi": r["offset_hi"],
                "sessions": canon.loads(r["sessions_json"]),
            }
            for r in self.conn.execute("SELECT * FROM gates ORDER BY gate_id")
        ]
        tickets = [
            canon.loads(r["envelope_json"])
            for r in self.conn.execute(
                "SELECT envelope_json FROM tickets ORDER BY ticket_id,generation"
            )
        ]
        events = []
        for r in self.conn.execute("SELECT * FROM ledger_events ORDER BY commit_seq"):
            events.append(
                {
                    "commit_seq": r["commit_seq"],
                    "kind": r["kind"],
                    "at": r["at"],
                    "envelope_id": r["envelope_id"],
                    "scan_record_id": r["scan_record_id"],
                    "request_id": r["request_id"],
                    "detail": canon.loads(r["detail_json"]),
                }
            )
        requests = [
            {
                "request_id": r["request_id"],
                "op": r["op"],
                "request_hash": r["request_hash"],
                "receipt_envelope": canon.loads(r["receipt_envelope_json"]),
                "created_commit_seq": r["created_commit_seq"],
            }
            for r in self.conn.execute("SELECT * FROM requests ORDER BY created_commit_seq")
        ]
        return {
            "format": "turnpass-log/v1",
            "schema_version": SCHEMA_VERSION,
            "gates": gates,
            "tickets": tickets,
            "events": events,
            "requests": requests,
        }

    # -- 内部小工具 ----------------------------------------------------------

    @staticmethod
    def _validate_request(request: dict, op: str, required: tuple[str, ...]) -> None:
        if not isinstance(request, dict):
            raise TurnpassError("BAD_REQUEST", "请求必须是 JSON 对象")
        if not isinstance(request.get("request_id"), str) or not request["request_id"]:
            raise TurnpassError("BAD_REQUEST", "request_id 必须是非空字符串")
        missing = [k for k in required if k not in request]
        if missing:
            raise TurnpassError("BAD_REQUEST", f"{op} 请求缺少字段: {', '.join(sorted(missing))}")

    @staticmethod
    def _validate_ticket_request(t: dict, expect_generation: int) -> None:
        for key in ("ticket_id", "session", "purpose", "holder_id"):
            if not isinstance(t.get(key), str) or not t[key]:
                raise TurnpassError("BAD_PAYLOAD", f"票据字段 {key} 必须是非空字符串")
        for key in ("seq", "window_start", "window_end", "issued_at"):
            val = t.get(key)
            if isinstance(val, bool) or not isinstance(val, int):
                raise TurnpassError("BAD_PAYLOAD", f"票据字段 {key} 必须是整数")
        if t["window_end"] < t["window_start"]:
            raise TurnpassError("BAD_PAYLOAD", "window_end 不得早于 window_start")
        if t["issued_at"] > t["window_start"]:
            raise TurnpassError("BAD_PAYLOAD", "issued_at 不得晚于 window_start")
        _ = expect_generation

    @staticmethod
    def _ticket_payload(t: dict, generation: int, replaces: str | None) -> dict:
        payload = {key: t[key] for key in TICKET_FIELDS if key in t}
        payload["generation"] = generation
        payload["replaces"] = replaces
        if "seq" not in payload:
            payload["seq"] = 0
        validate_ticket_payload(payload)
        return payload

    def _insert_ticket(
        self, envelope: dict, env_id: str, payload: dict, state: str, replaces: str | None
    ) -> None:
        self.conn.execute(
            "INSERT INTO tickets(envelope_id,ticket_id,generation,state,payload_json,"
            "envelope_json,replaces,issued_at) VALUES(?,?,?,?,?,?,?,?)",
            (
                env_id,
                payload["ticket_id"],
                payload["generation"],
                state,
                canon.dumps(payload),
                canon.dumps(envelope),
                replaces,
                payload["issued_at"],
            ),
        )

    def _append_event(
        self, commit_seq: int, kind: str, at: int, envelope_id: str | None,
        scan_record_id: str | None, request_id: str, detail: dict,
    ) -> None:
        self.conn.execute(
            "INSERT INTO ledger_events(commit_seq,kind,at,envelope_id,scan_record_id,"
            "request_id,detail_json) VALUES(?,?,?,?,?,?,?)",
            (
                commit_seq,
                kind,
                at,
                envelope_id,
                scan_record_id,
                request_id,
                canon.dumps(detail),
            ),
        )

    def _load_envelope(self, env_id: str) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM tickets WHERE envelope_id=?", (env_id,)).fetchone()
        if row is None:
            raise TurnpassError("UNKNOWN_TICKET", f"未知票据信封 {env_id}")
        return row

    def _latest_ticket(self, ticket_id: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM tickets WHERE ticket_id=? ORDER BY generation DESC LIMIT 1",
            (ticket_id,),
        ).fetchone()
