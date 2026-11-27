# -*- coding: utf-8 -*-
"""turnpass 包：离线演练票据核验与账本工具（仅依赖 Python 3.12 标准库）。"""

from .canon import dumps, loads, dump_bytes
from .crypto import Key, Keyring, sign_envelope, verify_envelope
from .model import TurnpassError
from .dcs import DiffSystem
from .audit import audit, parse_case
from .ledger import Ledger
from .verify import verify_log

__all__ = [
    "dumps",
    "loads",
    "dump_bytes",
    "Key",
    "Keyring",
    "sign_envelope",
    "verify_envelope",
    "TurnpassError",
    "DiffSystem",
    "audit",
    "parse_case",
    "Ledger",
    "verify_log",
]

__version__ = "1.0.0"
