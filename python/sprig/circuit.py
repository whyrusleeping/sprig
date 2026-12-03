"""Clear circuit evaluation and the global wire layout of §6."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .bits import nbytes, pack, unpack
from .graph import derive_graph
from .xof import AESPT, H


XOR, AND, INV = range(3)
Gate = tuple[int, int, int]  # opcode, a, b (unused for INV)
AES_ANDS = 16_000
AES_SHA256 = "0bff4c0cdd08b79a1bfaf7cd0ea1ab25bd62ac1071a583f88141f228e28f1d64"
DEFAULT_AES_PATH = Path(__file__).resolve().parents[2] / "circuits" / "aes256x2.txt"


@dataclass(frozen=True)
class Netlist:
    input_count: int
    gates: tuple[Gate, ...]
    outputs: tuple[int, ...]

    def evaluate(self, inputs: bytes) -> bytes:
        """Evaluate every wire in the clear, on packed witness/public inputs."""
        if len(inputs) != nbytes(self.input_count):
            raise ValueError("wrong netlist input length")
        wires = unpack(inputs, self.input_count).tolist()
        for op, a, b in self.gates:
            if op == XOR:
                wires.append(wires[a] ^ wires[b])
            elif op == AND:
                wires.append(wires[a] & wires[b])
            else:
                wires.append(wires[a] ^ 1)
        return pack([wires[i] for i in self.outputs])


@dataclass(frozen=True)
class Circuit:
    netlist: Netlist
    public_input: bytes

    def evaluate(self, witness: bytes) -> bytes:
        return self.netlist.evaluate(witness + self.public_input)


def _wire(token: bytes, upper: int) -> int:
    if not token.isdigit() or (len(token) > 1 and token[0] == ord("0")):
        raise ValueError("invalid decimal wire number in AES circuit")
    result = int(token)
    if result >= upper:
        raise ValueError("out-of-range wire number in AES circuit")
    return result


def load_aes_circuit(path: str | Path = DEFAULT_AES_PATH) -> Netlist:
    """Read, hash, parse, and count AND gates on every load (§6.2)."""
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != AES_SHA256:
        raise ValueError("AES circuit SHA-256 does not match §6.2")
    lines = raw.split(b"\n")
    if lines[:2] != [b"key 256", b"public 256"] or lines[-1] != b"":
        raise ValueError("invalid AES circuit header or final newline")
    ops = {b"X": (XOR, 3), b"A": (AND, 3), b"N": (INV, 2)}
    gates = []
    and_count = 0
    for q, line in enumerate(lines[2:-2], start=512):
        fields = line.split(b" ")
        op, size = ops.get(fields[0], (None, None))
        if len(fields) != size:
            raise ValueError("invalid AES gate line")
        a = _wire(fields[1], q)
        b = _wire(fields[2], q) if size == 3 else 0
        gates.append((op, a, b))
        and_count += op == AND
    if and_count != AES_ANDS:
        raise ValueError("AES circuit AND count does not match §6.2")
    fields = lines[-2].split(b" ")
    if len(fields) != 257 or fields[0] != b"out":
        raise ValueError("invalid AES circuit output line")
    outputs = tuple(_wire(token, 512 + len(gates)) for token in fields[1:])
    return Netlist(512, tuple(gates), outputs)


def build_circuit(params, gseed: bytes) -> Circuit:
    """Emit §6.1's four gates per edge, then map the validated AES netlist."""
    first_gate = params.W + params.P
    gates, outputs = [], []
    for i, (v0, v1, v2, v3, v4) in enumerate(derive_graph(params, gseed)):
        s = first_gate + 4 * i
        gates.extend(((XOR, v0, v1), (XOR, s, v2), (AND, v3, v4), (XOR, s + 1, s + 2)))
        outputs.append(s + 3)

    public = b""
    if params.aes is not None:
        public = H(params.param_id, AESPT, gseed, 32)
        aes_start = first_gate + 4 * params.m

        def global_wire(local: int) -> int:
            if local < 256:
                return params.n + local
            if local < 512:
                return params.W + local - 256
            return aes_start + local - 512

        for op, a, b in params.aes.gates:
            gates.append((op, global_wire(a), global_wire(b) if op != INV else 0))
        outputs.extend(map(global_wire, params.aes.outputs))
    return Circuit(Netlist(first_gate, tuple(gates), tuple(outputs)), public)
