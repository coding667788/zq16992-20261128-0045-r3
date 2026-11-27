# -*- coding: utf-8 -*-
"""规范 JSON 与 HMAC 信封测试。"""

import unittest

from turnpass import canon, crypto
from turnpass.canon import CanonicalError


class TestCanonical(unittest.TestCase):
    def test_key_order_and_no_whitespace(self):
        a = canon.dumps({"b": 1, "a": [1, {"x": 2, "y": 3}]})
        self.assertEqual(a, '{"a":[1,{"x":2,"y":3}],"b":1}')

    def test_deterministic_across_insertion_order(self):
        x = {"z": 1, "a": {"d": 4, "c": 3}, "m": [True, False, None]}
        y = {"m": [True, False, None], "a": {"c": 3, "d": 4}, "z": 1}
        self.assertEqual(canon.dump_bytes(x), canon.dump_bytes(y))

    def test_unicode_is_utf8_escaped_but_stable(self):
        obj = {"用途": "入场", "g": "闸口α"}
        text = canon.dumps(obj)
        self.assertEqual(canon.loads(text), obj)
        self.assertEqual(canon.dump_bytes(obj), canon.dump_bytes(canon.loads(text)))

    def test_float_rejected(self):
        with self.assertRaises(CanonicalError):
            canon.dumps({"t": 1.5})

    def test_non_string_key_rejected(self):
        with self.assertRaises(CanonicalError):
            canon.dumps({1: "x"})

    def test_roundtrip_byte_identity(self):
        obj = {"a": 1, "嵌套": [1, 2, {"k": "v"}]}
        self.assertEqual(canon.dump_bytes(canon.loads(canon.dumps(obj))), canon.dump_bytes(obj))


class TestEnvelope(unittest.TestCase):
    def setUp(self):
        self.kr = crypto.Keyring([crypto.Key("k1", b"secret-bytes")])

    def test_sign_and_verify_roundtrip(self):
        payload = {"ticket_id": "T1", "generation": 1, "window": [10, 20]}
        env = crypto.sign_envelope(payload, self.kr.default)
        self.assertEqual(crypto.verify_envelope(env, self.kr), payload)
        self.assertEqual(env["alg"], "HMAC-SHA256")
        self.assertEqual(env["kid"], "k1")

    def test_tamper_detected(self):
        env = crypto.sign_envelope({"a": 1}, self.kr.default)
        env["payload"]["a"] = 2
        with self.assertRaises(crypto.CryptoError):
            crypto.verify_envelope(env, self.kr)

    def test_sig_tamper_detected(self):
        env = crypto.sign_envelope({"a": 1}, self.kr.default)
        env["sig"] = "0" * len(env["sig"])
        with self.assertRaises(crypto.CryptoError):
            crypto.verify_envelope(env, self.kr)

    def test_unknown_kid(self):
        other = crypto.Keyring([crypto.Key("k2", b"other")])
        env = crypto.sign_envelope({"a": 1}, self.kr.default)
        with self.assertRaises(crypto.CryptoError):
            crypto.verify_envelope(env, other)

    def test_request_hash_ignores_id_but_catches_content(self):
        r1 = {"request_id": "x", "gate_id": "G1", "observed_at": 5}
        r2 = {"request_id": "x", "gate_id": "G1", "observed_at": 5}
        r3 = {"request_id": "x", "gate_id": "G1", "observed_at": 6}
        same_id_different = {"request_id": "DIFFERENT", "gate_id": "G1", "observed_at": 5}
        self.assertEqual(crypto.request_hash(r1), crypto.request_hash(r2))
        self.assertNotEqual(crypto.request_hash(r1), crypto.request_hash(r3))
        # request_id 不参与指纹
        self.assertEqual(crypto.request_hash(r1), crypto.request_hash(same_id_different))


if __name__ == "__main__":
    unittest.main()
