# -*- coding: utf-8 -*-
"""规范 JSON 序列化。

所有需要签名、需要逐字节比较的对象都必须经 ``dumps`` 处理。规则：

* 字典按键名升序输出（UTF-8 码位序，与 Python ``sorted`` 一致）；
* 无任何多余空白；
* 键与字符串使用 ``ensure_ascii=False`` 的 JSON 转义，UTF-8 编码；
* 整数不允许带小数点，布尔/空仅 ``true``/``false``/``null``；
* 顶层只能是 dict / list，禁止 NaN/Infinity。

同一份语义内容在任何机器、任何 Python 版本上得到完全相同的字节串，
HMAC 才有确定结果。
"""

from __future__ import annotations

import json
from typing import Any

__all__ = ["CanonicalError", "dumps", "dump_bytes", "loads", "stable_hash_input"]


class CanonicalError(ValueError):
    """对象无法按 turnpass 规范序列化。"""


def _check(value: Any, path: str) -> None:
    if isinstance(value, dict):
        for k in value.keys():
            if not isinstance(k, str):
                raise CanonicalError(f"{path}: 字典键必须是字符串，得到 {type(k).__name__}")
        for k, v in value.items():
            _check(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _check(v, f"{path}[{i}]")
    elif isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return
    elif isinstance(value, float):
        raise CanonicalError(f"{path}: 规范 JSON 不允许浮点值，请改用整数")
    else:
        raise CanonicalError(f"{path}: 不支持的类型 {type(value).__name__}")


def dumps(obj: Any) -> str:
    """返回规范 JSON 字符串（不含尾随换行）。"""
    if not isinstance(obj, (dict, list)):
        raise CanonicalError("规范 JSON 顶层必须是对象或数组")
    _check(obj, "$")
    return json.dumps(
        obj,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def dump_bytes(obj: Any) -> bytes:
    """规范 JSON 的 UTF-8 字节串，签名与哈希的输入。"""
    return dumps(obj).encode("utf-8")


def loads(data: str | bytes) -> Any:
    """解析 JSON；本工具只产出对象/数组，解析结果同样做结构校验。"""
    obj = json.loads(data)
    _check(obj, "$")
    return obj


def stable_hash_input(obj: Any) -> bytes:
    """请求内容指纹的输入字节（去掉请求 ID 后的规范对象）。"""
    return dump_bytes(obj)
