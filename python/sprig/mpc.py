"""Batched MPC-in-the-head evaluation (§7 and §10.5)."""

from itertools import chain
from typing import NamedTuple

import numpy as np

from .bits import nbytes, pack_rows, unpack, unpack_rows
from .circuit import XOR, AND
from .xof import H, TAPE, COMMIT, CHALLENGE


class SigningRound(NamedTuple):
    w2: bytes
    transcripts: tuple[bytes, ...]
    outputs: tuple[bytes, ...]
    commitments: tuple[bytes, ...]


def _tape(params, salt, j, party, seed):
    return H(params.param_id, TAPE, (salt, j.to_bytes(2, "little"), bytes((party,)), seed),
             nbytes(params.W) + nbytes(params.A))


def _tapes(params, salt, parties, seeds):
    data = b"".join(_tape(params, salt, j, i, seed)
                    for j, (ids, row) in enumerate(zip(parties, seeds))
                    for i, seed in zip(ids, row))
    rows = np.frombuffer(data, dtype=np.uint8).reshape(params.T, len(parties[0]), -1)
    offset = nbytes(params.W)
    return (unpack_rows(rows[..., :offset], params.W),
            unpack_rows(rows[..., offset:], params.A))


def _commit(params, salt, j, party, seed, transcript, w2):
    return H(params.param_id, COMMIT, (salt, j.to_bytes(2, "little"), bytes((party,)),
                                      seed, transcript, w2 if party == 2 else b""), 64)


def _lanes(bits):
    """(repetition, slot, wire) bits -> (wire, slot, packed repetitions)."""
    return pack_rows(bits.transpose(2, 1, 0))


def _fields(lanes, T):
    """(wire, slot, packed repetitions) -> (repetition, slot, packed wires)."""
    return pack_rows(unpack_rows(lanes, T).transpose(2, 1, 0))


def _and_share(a, b, next_a, next_b, pads):
    # pads is r_i XOR r_{i+1}, precomputed for this AND gate.
    return (a & b) ^ (next_a & b) ^ (a & next_b) ^ pads


def _evaluate(params, circuit, parties, inputs, random_bits, given=None):
    """Evaluate one gate at a time, packing eight parallel repetitions per byte.

    Signing slots are absolute parties (0,1,2). Verification slots are (e,e+1),
    potentially different parties in each repetition; the second slot's AND
    outputs are then supplied in `given` as (gate, packed repetitions).
    """
    party0 = pack_rows(np.asarray(parties).T == 0)
    netlist = circuit.netlist
    wires = np.empty((netlist.input_count + len(netlist.gates), *party0.shape), dtype=np.uint8)
    wires[:params.W] = _lanes(inputs)
    public = unpack(circuit.public_input, params.P)
    wires[params.W:netlist.input_count] = public[:, None, None] * party0

    random = _lanes(random_bits)
    next_party = (1, 2, 0)
    if given is None:
        pads = random ^ random[:, next_party, :]
    else:
        pads = random[:, 0] ^ random[:, 1]
    transcripts = np.empty_like(random)
    g = 0
    for wire, (op, a, b) in enumerate(netlist.gates, netlist.input_count):
        if op == XOR:
            wires[wire] = wires[a] ^ wires[b]
        elif op == AND:
            left, right = wires[a], wires[b]
            if given is None:
                wires[wire] = _and_share(left, right, left[next_party, :], right[next_party, :], pads[g])
            else:
                wires[wire, 0] = _and_share(left[0], right[0], left[1], right[1], pads[g])
                wires[wire, 1] = given[g]
            transcripts[g] = wires[wire]
            g += 1
        else:
            wires[wire] = wires[a] ^ party0

    return _fields(transcripts, params.T), _fields(wires[list(netlist.outputs)], params.T)


def sign_views(params, circuit, witness, target, salt, seeds) -> list[SigningRound]:
    parties = [(0, 1, 2)] * params.T
    shares, random_bits = _tapes(params, salt, parties, seeds)
    shares[:, 2] = unpack(witness, params.W) ^ shares[:, 0] ^ shares[:, 1]
    w2 = pack_rows(shares[:, 2])
    transcripts, outputs = _evaluate(params, circuit, parties, shares, random_bits)
    if not np.all((outputs[:, 0] ^ outputs[:, 1] ^ outputs[:, 2]) == np.frombuffer(target, dtype=np.uint8)):
        raise RuntimeError("MPC outputs do not XOR to the public target")

    rounds = []
    for j in range(params.T):
        extra = w2[j].tobytes()
        t = tuple(row.tobytes() for row in transcripts[j])
        out = tuple(row.tobytes() for row in outputs[j])
        com = tuple(_commit(params, salt, j, i, seeds[j][i], t[i], extra) for i in range(3))
        rounds.append(SigningRound(extra, t, out, com))
    return rounds


def verify_round_data(params, circuit, target, salt, trits, responses):
    """Reconstruct D_j in canonical party order, not in opening order."""
    parties = [(e, (e + 1) % 3) for e in trits]
    seeds = [(z.seed_e, z.seed_next) for z in responses]
    shares, random_bits = _tapes(params, salt, parties, seeds)
    for j, (ids, z) in enumerate(zip(parties, responses)):
        for slot, i in enumerate(ids):
            if i == 2:
                shares[j, slot] = unpack(z.w2, params.W)

    t_next = np.frombuffer(b"".join(z.transcript_next for z in responses), dtype=np.uint8)
    t_next = _lanes(unpack_rows(t_next.reshape(params.T, 1, -1), params.A))[:, 0]
    transcripts, outputs = _evaluate(params, circuit, parties, shares, random_bits, given=t_next)
    hidden_outputs = np.frombuffer(target, dtype=np.uint8) ^ outputs[:, 0] ^ outputs[:, 1]
    for j, ((e, f), z) in enumerate(zip(parties, responses)):
        h = (e + 2) % 3
        out, com = [b""] * 3, [b""] * 3
        out[e], out[f], out[h] = outputs[j, 0].tobytes(), outputs[j, 1].tobytes(), hidden_outputs[j].tobytes()
        com[e] = _commit(params, salt, j, e, z.seed_e, transcripts[j, 0].tobytes(), z.w2)
        com[f] = _commit(params, salt, j, f, z.seed_next, z.transcript_next, z.w2)
        com[h] = z.hidden_commitment
        yield b"".join(out + com)


def challenge(params, salt, mu, repetitions) -> list[int]:
    stream = H(params.param_id, CHALLENGE, chain((salt, mu), repetitions))
    trits = []
    while True:
        byte = stream.read(1)[0]
        for shift in (0, 2, 4, 6):
            trit = (byte >> shift) & 3
            if trit != 3:
                trits.append(trit)
                if len(trits) == params.T:
                    return trits
