"""Regenerate §14 inputs and check every published vector."""

from hashlib import sha256, shake_256
import json
from pathlib import Path
import unittest

from sprig import Params, keygen, sign, verify
from sprig.bits import nbytes
from sprig.circuit import AES_SHA256
from sprig.scheme import message_digest


KAT_DIR = Path(__file__).resolve().parents[2] / "kat"


def kat_input(params, index):
    m = (0, 1, 31, 32, 33, 100, 255, 1000, 4096, 10000)[index]
    c = (0, 0, 1, 0, 255, 16, 0, 32, 1, 255)[index]
    data = shake_256(b"SPRIG-v0-KAT" + bytes((params.param_id, index))).digest(32 + m + c)
    return data[:32], data[32:32 + m], data[32 + m:], bytes(32)


class KnownAnswers(unittest.TestCase):
    def _check_set(self, name, basename):
        params = Params(name)
        doc = json.loads((KAT_DIR / (basename + ".json")).read_text(encoding="utf-8"))
        metadata = {k: v for k, v in doc.items() if k != "vectors"}
        if isinstance(metadata.get("aes_circuit_sha256"), str):
            metadata["aes_circuit_sha256"] = metadata["aes_circuit_sha256"].lower()
        self.assertEqual(metadata, {
            "scheme": "sprig-v0", "param_set": name, "param_id": params.param_id,
            "aes_circuit_sha256": AES_SHA256 if params.aes is not None else None,
        })
        self.assertEqual([vector["index"] for vector in doc["vectors"]], list(range(10)))
        for index, expected in enumerate(doc["vectors"]):
            with self.subTest(param_set=name, vector=index):
                sk, msg, ctx, rnd = kat_input(params, index)
                pk, recovered_sk = keygen(params, sk)
                sig = sign(params, recovered_sk, msg, ctx, rnd)
                mu = message_digest(params, pk, msg, ctx)
                chal = sig[32:32 + nbytes(2 * params.T)]
                actual = dict(index=index, sk_seed=recovered_sk.hex(), msg=msg.hex(), ctx=ctx.hex(),
                              rnd=rnd.hex(), pk=pk.hex(), mu=mu.hex(), salt=sig[:32].hex(),
                              chal=chal.hex(), sig_len=len(sig), sig_sha256=sha256(sig).hexdigest())
                self.assertEqual(recovered_sk, sk)
                self.assertTrue(verify(params, pk, msg, ctx, sig))
                self.assertEqual(actual.keys(), expected.keys())
                for field, value in actual.items():
                    with self.subTest(field=field):
                        want = expected[field]
                        self.assertEqual(value, want.lower() if isinstance(want, str) else want)

    def test_toy(self):
        self._check_set("toy", "toy")

    def test_g256(self):
        self._check_set("G-256", "g256")

    def test_ga256(self):
        self._check_set("GA-256", "ga256")
