# -*- coding: utf-8 -*-
"""turnpass 命令行：UTF-8 JSON in / UTF-8 JSON out。

用法总览::

    python -m turnpass.cli keygen    --key-file K
    python -m turnpass.cli issue     --db D --key-file K --gates G --in REQ
    python -m turnpass.cli reschedule ...
    python -m turnpass.cli revoke    ...
    python -m turnpass.cli redeem    ...
    python -m turnpass.cli audit     --key-file K --in CASE
    python -m turnpass.cli verify    --key-file K --in LOG
    python -m turnpass.cli export     --db D --out LOG

除 keygen 外所有输入都可以用 ``--in -``（默认）从 stdin 读 UTF-8 JSON，
用 ``--out -``（默认）向 stdout 写。业务错误以非零退出码与
``{"error": {...}}`` 对象返回；业务上被拒绝的兑付仍是 exit 0 的
正常回执（REJECTED 是合法结论，不是进程错误）。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sqlite3
import sys

from . import canon, crypto
from .audit import parse_case, audit as run_audit
from .ledger import Ledger
from .model import TurnpassError
from .verify import verify_log

# Windows 控制台默认可能是 GBK；本工具对外一律 UTF-8
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")


def _read_json(path: str):
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(os.fspath(path), "rb") as f:
            data = f.read()
    if not data.strip():
        raise TurnpassError("BAD_REQUEST", "输入为空，期望 UTF-8 JSON")
    return canon.loads(data.decode("utf-8"))


def _write_json(path: str, obj) -> None:
    data = canon.dumps(obj).encode("utf-8")
    if path == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.write(b"\n")
        sys.stdout.buffer.flush()
    else:
        with open(os.fspath(path), "wb") as f:
            f.write(data)
            f.write(b"\n")


def _load_keyring(path: str) -> crypto.Keyring:
    return crypto.Keyring.from_file(path)


def _gates_for(request: dict, args) -> list[dict]:
    path = args.gates
    if path is None:
        raise TurnpassError("BAD_REQUEST", "写操作必须用 --gates 提供闸口注册表")
    doc = _read_json(path)
    gates = doc.get("gates") if isinstance(doc, dict) else doc
    if not isinstance(gates, list):
        raise TurnpassError("BAD_REQUEST", "闸口文件需要 gates 数组")
    return gates


def _emit(result, out_path: str) -> int:
    _write_json(out_path, result.to_dict() if hasattr(result, "to_dict") else result)
    return 0


def cmd_keygen(args) -> int:
    secret = os.urandom(32)
    kid = args.kid
    doc = {
        "keys": [
            {
                "kid": kid,
                "alg": "HMAC-SHA256",
                "secret_b64": base64.b64encode(secret).decode("ascii"),
            }
        ]
    }
    _write_json(args.key_file, doc)
    _write_json(args.out, {"kid": kid, "key_file": args.key_file})
    return 0


def _open_ledger(args) -> tuple[Ledger, crypto.Keyring]:
    keyring = _load_keyring(args.key_file)
    return Ledger(args.db, keyring), keyring


def cmd_issue(args) -> int:
    request = _read_json(args.inp)
    ledger, _ = _open_ledger(args)
    try:
        result = ledger.issue(request, _gates_for(request, args))
        return _emit(result, args.out)
    finally:
        ledger.close()


def cmd_reschedule(args) -> int:
    request = _read_json(args.inp)
    ledger, _ = _open_ledger(args)
    try:
        result = ledger.reschedule(request, _gates_for(request, args))
        return _emit(result, args.out)
    finally:
        ledger.close()


def cmd_revoke(args) -> int:
    request = _read_json(args.inp)
    ledger, _ = _open_ledger(args)
    try:
        result = ledger.revoke(request, _gates_for(request, args))
        return _emit(result, args.out)
    finally:
        ledger.close()


def cmd_redeem(args) -> int:
    request = _read_json(args.inp)
    ledger, _ = _open_ledger(args)
    try:
        result = ledger.redeem(request, _gates_for(request, args))
        return _emit(result, args.out)
    finally:
        ledger.close()


def cmd_audit(args) -> int:
    doc = _read_json(args.inp)
    keyring = _load_keyring(args.key_file)
    case = parse_case(doc, keyring)
    result = run_audit(case)
    _write_json(args.out, result.to_dict())
    return 0


def cmd_verify(args) -> int:
    log = _read_json(args.inp)
    keyring = _load_keyring(args.key_file)
    report = verify_log(log, keyring)
    _write_json(args.out, report)
    return 0 if report["ok"] else 3


def cmd_export(args) -> int:
    keyring = _load_keyring(args.key_file)
    ledger = Ledger(args.db, keyring)
    try:
        log = ledger.export_log()
    finally:
        ledger.close()
    _write_json(args.out, log)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="turnpass",
        description="离线演练票据核验与账本工具（HMAC-SHA256 / SQLite / 整数模拟时钟）",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen", help="生成一把公开测试密钥（夹具用假密钥）")
    p.add_argument("--key-file", required=True)
    p.add_argument("--kid", default="test-2026-1")
    p.add_argument("--out", default="-")
    p.set_defaults(func=cmd_keygen)

    def add_writer(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--db", required=True)
        sp.add_argument("--key-file", required=True)
        sp.add_argument("--gates", required=True)
        sp.add_argument("--in", dest="inp", default="-")
        sp.add_argument("--out", default="-")

    for name, func in (
        ("issue", cmd_issue),
        ("reschedule", cmd_reschedule),
        ("revoke", cmd_revoke),
        ("redeem", cmd_redeem),
    ):
        sp = sub.add_parser(name)
        add_writer(sp)
        sp.set_defaults(func=func)

    sp = sub.add_parser("audit", help="对候选兑付做全解释审计")
    sp.add_argument("--key-file", required=True)
    sp.add_argument("--in", dest="inp", default="-")
    sp.add_argument("--out", default="-")
    sp.set_defaults(func=cmd_audit)

    sp = sub.add_parser("verify", help="从日志包重建并复核（exit 3 表示复核失败）")
    sp.add_argument("--key-file", required=True)
    sp.add_argument("--in", dest="inp", default="-")
    sp.add_argument("--out", default="-")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("export", help="导出可独立复核的日志包")
    sp.add_argument("--db", required=True)
    sp.add_argument("--key-file", required=True)
    sp.add_argument("--out", default="-")
    sp.set_defaults(func=cmd_export)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except TurnpassError as exc:
        payload = {"code": exc.code, "message": exc.message}
        if exc.conflict:
            payload["conflict"] = exc.conflict
        _write_json(args.out if hasattr(args, "out") else "-", {"error": payload})
        return 2
    except sqlite3.OperationalError as exc:
        # 锁等待超时等：明确报错而不是吞掉，调用方可凭请求 ID 重放
        _write_json(
            args.out if hasattr(args, "out") else "-",
            {"error": {"code": "LEDGER_BUSY", "message": str(exc)}},
        )
        return 4
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        _write_json(
            args.out if hasattr(args, "out") else "-",
            {"error": {"code": "IO_OR_JSON", "message": str(exc)}},
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
