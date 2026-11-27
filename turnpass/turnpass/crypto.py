# -*- coding: utf-8 -*-
"""HMAC-SHA256 签名信封与密钥处理。

信封是自描述的规范 JSON 对象::

    {"alg": "HMAC-SHA256", "kid": "test-2026-1",
     "payload": <业务对象>, "sig": "<hex>"}

签名覆盖 ``{"alg":..., "kid":..., "payload":...}`` 的规范字节，
不包含 ``sig`` 本身。校验必须重新计算并使用 ``hmac.compare_digest``
做常量时间比较。
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from . import canon

__all__ = [
    "Key",
    "Keyring",
    "CryptoError",
    "sign_envelope",
    "verify_envelope",
    "request_hash",
    "hex_digest",
]

ALG = "HMAC-SHA256"


class CryptoError(ValueError):
    """签名缺失、算法不符或验签失败。"""


@dataclass(frozen=True)
class Key:
    kid: str
    secret: bytes


class Keyring:
    """按 kid 索引的公开测试密钥集合（夹具密钥，全部是假数据）。"""

    def __init__(self, keys: list[Key]):
        if not keys:
            raise ValueError("Keyring 至少需要一把密钥")
        self._keys: dict[str, Key] = {}
        for k in keys:
            if k.kid in self._keys:
                raise ValueError(f"重复的 kid: {k.kid}")
            self._keys[k.kid] = k

    @classmethod
    def from_file(cls, path: str) -> "Keyring":
        """读取 UTF-8 JSON 密钥文件：``{"keys":[{"kid":...,"secret_b64":...}]}``。"""
        import base64
        import os

        with open(os.fspath(path), "r", encoding="utf-8") as f:
            doc = canon.loads(f.read())
        raw = doc.get("keys") if isinstance(doc, dict) else None
        if not isinstance(raw, list) or not raw:
            raise CryptoError("密钥文件必须包含非空 keys 数组")
        keys: list[Key] = []
        for item in raw:
            if not isinstance(item, dict):
                raise CryptoError("密钥条目必须是对象")
            kid = item.get("kid")
            secret_b64 = item.get("secret_b64")
            if not isinstance(kid, str) or not isinstance(secret_b64, str):
                raise CryptoError("密钥条目需要字符串 kid 与 secret_b64")
            secret = base64.b64decode(secret_b64, validate=True)
            keys.append(Key(kid=kid, secret=secret))
        return cls(keys)

    def get(self, kid: str) -> Key:
        try:
            return self._keys[kid]
        except KeyError:
            raise CryptoError(f"未知 kid: {kid}") from None

    @property
    def default(self) -> Key:
        return next(iter(self._keys.values()))

    def kids(self) -> list[str]:
        return list(self._keys.keys())


def hex_digest(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def sign_envelope(payload: object, key: Key) -> dict:
    """对业务对象签名，返回信封 dict（签名后内容不可再改）。"""
    body = {"alg": ALG, "kid": key.kid, "payload": payload}
    sig = hex_digest(key.secret, canon.dump_bytes(body))
    return {"alg": ALG, "kid": key.kid, "payload": payload, "sig": sig}


def verify_envelope(envelope: object, keyring: Keyring) -> dict:
    """验签并返回其中的 payload；任何结构/签名问题都抛 CryptoError。"""
    if not isinstance(envelope, dict):
        raise CryptoError("信封必须是 JSON 对象")
    alg = envelope.get("alg")
    kid = envelope.get("kid")
    sig = envelope.get("sig")
    if "payload" not in envelope:
        raise CryptoError("信封缺少 payload")
    if alg != ALG:
        raise CryptoError(f"不支持的 alg: {alg!r}")
    if not isinstance(kid, str) or not isinstance(sig, str):
        raise CryptoError("信封 kid/sig 必须是字符串")
    key = keyring.get(kid)
    body = {"alg": alg, "kid": kid, "payload": envelope["payload"]}
    expected = hex_digest(key.secret, canon.dump_bytes(body))
    if not hmac.compare_digest(expected, sig):
        raise CryptoError("HMAC 校验失败：信封内容被改动或密钥不匹配")
    if not isinstance(envelope["payload"], dict):
        raise CryptoError("信封 payload 必须是 JSON 对象")
    return envelope["payload"]


def request_hash(request: dict) -> str:
    """请求内容指纹。

    稳定请求 ID 单独存放，不参与指纹；同请求 ID 重放时比较该指纹，
    不同内容即 ``REQUEST_CONFLICT``。
    """
    body = {k: v for k, v in request.items() if k != "request_id"}
    return hashlib.sha256(canon.dump_bytes(body)).hexdigest()
