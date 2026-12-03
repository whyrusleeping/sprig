"""Check the frozen AES netlist against independent AES-256 test code."""

from hashlib import sha256
from pathlib import Path
import random
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sprig import Params
from sprig.bits import pack, unpack
from sprig.circuit import AND, AES_ANDS, AES_SHA256, DEFAULT_AES_PATH, build_circuit
from sprig.graph import derive_graph


def _xtime(x):
    return ((x << 1) ^ (0x11b if x & 0x80 else 0)) & 0xff


def _mul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a, b = _xtime(a), b >> 1
    return result


def _sbox(byte):
    # Field inverse via x^254 (also maps zero to zero), then the affine map.
    base, x = byte, 1
    for bit in range(8):
        if (254 >> bit) & 1:
            x = _mul(x, base)
        base = _mul(base, base)
    result = x ^ 0x63
    for shift in range(1, 5):
        result ^= ((x << shift) | (x >> (8 - shift))) & 0xff
    return result


_S = tuple(_sbox(n) for n in range(256))


def _aes256(key, block):
    """Byte-oriented FIPS 197 AES-256, for tests only."""
    schedule, rcon = list(key), 1
    for word in range(8, 60):
        temp = schedule[-4:]
        if word % 8 == 0:
            temp = [_S[x] for x in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif word % 8 == 4:
            temp = [_S[x] for x in temp]
        schedule.extend(x ^ y for x, y in zip(schedule[4 * word - 32:4 * word - 28], temp))

    state = [x ^ y for x, y in zip(block, schedule[:16])]
    for rnd in range(1, 15):
        state = [_S[state[4 * ((col + row) % 4) + row]] for col in range(4) for row in range(4)]
        if rnd != 14:
            for i in range(0, 16, 4):
                a, b, c, d = state[i:i+4]
                t = a ^ b ^ c ^ d
                state[i:i+4] = [a ^ t ^ _xtime(a ^ b), b ^ t ^ _xtime(b ^ c),
                                c ^ t ^ _xtime(c ^ d), d ^ t ^ _xtime(d ^ a)]
        state = [x ^ y for x, y in zip(state, schedule[16 * rnd:16 * (rnd + 1)])]
    return bytes(state)


class Circuits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = Params("GA-256")

    def test_aes_fips197_and_zero_block(self):
        aes = self.params.aes
        key = bytes(range(32))
        p = bytes.fromhex("00112233445566778899aabbccddeeff")
        c = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(_aes256(key, p), c)
        self.assertEqual(aes.evaluate(key + p + p), c + c)
        self.assertEqual(aes.evaluate(key + p + bytes(16)), c + _aes256(key, bytes(16)))

    def test_aes_random_keys_and_distinct_blocks(self):
        rng = random.Random(457)
        for sample in range(4):
            with self.subTest(sample=sample):
                key, p0, p1 = rng.randbytes(32), rng.randbytes(16), rng.randbytes(16)
                self.assertNotEqual(p0, p1)
                self.assertEqual(self.params.aes.evaluate(key + p0 + p1),
                                 _aes256(key, p0) + _aes256(key, p1))

    def test_aes_loader_revalidates_each_load(self):
        original = DEFAULT_AES_PATH.read_bytes()
        self.assertEqual(sha256(original).hexdigest(), AES_SHA256)
        self.assertEqual(sum(op == AND for op, _, _ in self.params.aes.gates), AES_ANDS)
        altered = original.replace(b"\nA ", b"\nX ", 1)
        self.assertNotEqual(original, altered)
        with TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as tmp:
            path = Path(tmp) / "aes256x2.txt"
            path.write_bytes(original)
            self.assertIsNotNone(Params("GA-256", aes_path=path).aes)
            path.write_bytes(altered)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                Params("GA-256", aes_path=path)
            # Isolate the count check by authorizing the altered digest in this test.
            with patch("sprig.circuit.AES_SHA256", sha256(altered).hexdigest()):
                with self.assertRaisesRegex(ValueError, "AND count"):
                    Params("GA-256", aes_path=path)

    def test_goldreich_matches_direct_formula(self):
        params = Params("G-256")
        rng = random.Random(133)
        gseed, x = rng.randbytes(32), rng.randbytes(params.W // 8)
        edges = derive_graph(params, gseed)
        self.assertEqual(len(edges), params.m)
        self.assertEqual(edges, derive_graph(params, gseed))
        self.assertTrue(all(len(set(edge)) == 5 and min(edge) >= 0 and max(edge) < params.n
                            for edge in edges))
        b = unpack(x, params.n)
        expected = pack([b[v0] ^ b[v1] ^ b[v2] ^ (b[v3] & b[v4])
                         for v0, v1, v2, v3, v4 in edges])
        self.assertEqual(build_circuit(params, gseed).evaluate(x), expected)
