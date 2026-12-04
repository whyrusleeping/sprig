"""Round-trip signatures and representative malformed or modified inputs."""

import random
import unittest
from unittest.mock import patch

from sprig import Params, keygen, sign, verify
from sprig.bits import nbytes, pack, pack_rows, unpack, zero_padding
from sprig.encoding import Response, encode_signature
from sprig.mpc import _commit, _evaluate, _tapes, challenge, sign_views, verify_round_data
from sprig.scheme import _derive, message_digest
from sprig.xof import GRAPH, H


def _flip(data, octet, bit):
    return data[:octet] + bytes((data[octet] ^ (1 << bit),)) + data[octet + 1:]


class Signatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng = random.Random(137)
        cls.fixtures = []
        for name in ("toy", "G-256", "GA-256"):
            p = Params(name)
            pk, sk = keygen(p, rng.randbytes(32))
            msg, ctx, rnd = rng.randbytes(35), rng.randbytes(7), rng.randbytes(32)
            cls.fixtures.append((p, pk, sk, msg, ctx, rnd, sign(p, sk, msg, ctx, rnd)))

    def test_round_trip_and_binding(self):
        for p, pk, _, msg, ctx, _, sig in self.fixtures:
            with self.subTest(param_set=p.name):
                self.assertIs(verify(p, pk, msg, ctx, sig), True)
                self.assertIs(verify(p, pk, msg + b"x", ctx, sig), False)
                self.assertIs(verify(p, pk, msg, ctx + b"x", sig), False)
                self.assertIs(verify(p, _flip(pk, len(pk) - 1, 0), msg, ctx, sig), False)
                self.assertIs(verify(p, pk[:-1], msg, ctx, sig), False)

    def test_sampled_single_bit_flips(self):
        rng = random.Random(856)
        for p, pk, _, msg, ctx, _, sig in self.fixtures:
            start = 32 + nbytes(2 * p.T)
            offsets = [0, 32, start, start + 64, start + 96, start + 128, len(sig) - 1]
            for offset in offsets:
                bit = rng.randrange(8)
                with self.subTest(param_set=p.name, offset=offset, bit=bit):
                    self.assertIs(verify(p, pk, msg, ctx, _flip(sig, offset, bit)), False)

    def test_signature_encodings_and_size_limits(self):
        for p, pk, sk, msg, ctx, rnd, sig in self.fixtures:
            trit3 = sig[:32] + bytes((sig[32] | 3,)) + sig[33:]
            bad = {"empty": b"", "truncated": sig[:-1], "extended": sig + b"\0", "trit 3": trit3}
            if 2 * p.T % 8:
                for bit in range(4, 8):
                    bad[f"padding bit {bit}"] = _flip(sig, 31 + nbytes(2 * p.T), bit)
            for label, malformed in bad.items():
                with self.subTest(param_set=p.name, malformed=label):
                    self.assertIs(verify(p, pk, msg, ctx, malformed), False)
            with self.subTest(param_set=p.name, malformed="wrong input lengths"):
                self.assertIs(verify(p, pk, msg, bytes(256), sig), False)
                for invalid in ((sk[:-1], msg, ctx, rnd), (sk, msg, bytes(256), rnd),
                                (sk, msg, ctx, rnd[:-1])):
                    with self.assertRaises(ValueError):
                        sign(p, *invalid)

    def test_fuzz_random_bytes_rejects_without_raising(self):
        rng = random.Random(661)
        for p, pk, _, _, _, _, sig in self.fixtures:
            head = 32 + nbytes(2 * p.T)
            for i in range(12):
                with self.subTest(param_set=p.name, sample=i):
                    public = rng.randbytes(len(pk) if i % 2 else rng.randrange(len(pk)))
                    ctx = rng.randbytes(rng.randrange(280))
                    blob = rng.randbytes(rng.choice((rng.randrange(256), len(sig))))
                    self.assertIs(verify(p, public, rng.randbytes(i), ctx, blob), False)
            # This shape passes the parser and exercises the replay with arbitrary bytes.
            garbage = sig[:head] + rng.randbytes(len(sig) - head)
            self.assertIs(verify(p, rng.randbytes(len(pk)), b"", b"", garbage), False)
            self.assertIs(verify(p, None, b"", b"", sig), False)

    def test_signer_rejects_a_mismatched_target(self):
        p, pk, sk, msg, ctx, rnd, _ = self.fixtures[0]
        witness, circuit, _ = _derive(p, sk)
        with patch("sprig.scheme._derive", return_value=(witness, circuit, _flip(pk, len(pk)-1, 0))):
            with self.assertRaisesRegex(RuntimeError, "public target"):
                sign(p, sk, msg, ctx, rnd)

    def test_every_single_bit_flip_on_toy(self):
        p, pk, _, msg, ctx, _, sig = self.fixtures[0]
        for i in range(8 * len(sig)):
            if verify(p, pk, msg, ctx, _flip(sig, i // 8, i % 8)):
                self.fail(f"flipping bit {i} kept the signature valid")

    def test_honest_procedure_on_a_wrong_witness_fails(self):
        # §14: run the repetitions and responses directly, without step 5's
        # self-check, on a witness whose image is not the public key's.
        p, pk, sk, msg, ctx, _, _ = self.fixtures[0]
        witness, circuit, _ = _derive(p, sk)
        wrong = _flip(witness, 0, 0)
        self.assertNotEqual(circuit.evaluate(wrong), pk[32:])
        rng = random.Random(4242)
        salt = rng.randbytes(32)
        seeds = [tuple(rng.randbytes(32) for _ in range(3)) for _ in range(p.T)]
        parties = [(0, 1, 2)] * p.T
        shares, random_bits = _tapes(p, salt, parties, seeds)
        shares[:, 2] = unpack(wrong, p.W) ^ shares[:, 0] ^ shares[:, 1]
        w2 = pack_rows(shares[:, 2])
        transcripts, outputs = _evaluate(p, circuit, parties, shares, random_bits)
        mu = message_digest(p, pk, msg, ctx)
        rounds = []
        for j in range(p.T):
            t = tuple(row.tobytes() for row in transcripts[j])
            out = tuple(row.tobytes() for row in outputs[j])
            com = tuple(_commit(p, salt, j, i, seeds[j][i], t[i], w2[j].tobytes()) for i in range(3))
            rounds.append((t, out, com))
        trits = challenge(p, salt, mu, (b"".join(out + com) for _, out, com in rounds))
        responses = [Response(com[(e + 2) % 3], seeds[j][e], seeds[j][(e + 1) % 3], t[(e + 1) % 3],
                              w2[j].tobytes() if e else b"")
                     for j, (e, (t, _, com)) in enumerate(zip(trits, rounds))]
        self.assertIs(verify(p, pk, msg, ctx, encode_signature(salt, trits, responses)), False)


class PrimitivesAndViews(unittest.TestCase):
    def test_bit_packing_and_padding(self):
        rng = random.Random(781)
        for length in range(34):
            bits = [rng.randrange(2) for _ in range(length)]
            data = pack(bits)
            self.assertEqual(data, sum(b << i for i, b in enumerate(bits)).to_bytes(nbytes(length), "little"))
            self.assertEqual(unpack(data, length).tolist(), bits)
            self.assertTrue(zero_padding(data, length))
            if length % 8:
                bad = _flip(data, len(data) - 1, length % 8)
                self.assertFalse(zero_padding(bad, length))
                self.assertEqual(unpack(bad, length).tolist(), bits)

    def test_xof_stream_is_one_continuous_prefix(self):
        stream = H(0, GRAPH, b"sample")
        self.assertEqual(b"".join(stream.read(n) for n in (1, 254, 2, 77, 999)),
                         H(0, GRAPH, b"sample", 1333))

    def test_verifier_reconstructs_signer_round_data_for_all_openings(self):
        p = Params("toy")
        rng = random.Random(11)
        witness, circuit, pk = _derive(p, rng.randbytes(32))
        salt = rng.randbytes(32)
        seeds = [tuple(rng.randbytes(32) for _ in range(3)) for _ in range(p.T)]
        views = sign_views(p, circuit, witness, pk[32:], salt, seeds)
        expected = [b"".join(v.outputs + v.commitments) for v in views]
        for e in range(3):
            f, h = (e + 1) % 3, (e + 2) % 3
            responses = [Response(v.commitments[h], row[e], row[f], v.transcripts[f], v.w2 if e else b"")
                         for row, v in zip(seeds, views)]
            actual = list(verify_round_data(p, circuit, pk[32:], salt, [e] * p.T, responses))
            self.assertEqual(actual, expected)
