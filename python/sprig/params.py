"""The three named parameter sets of §4."""

from dataclasses import InitVar, dataclass, field
from pathlib import Path

from .circuit import AES_ANDS, DEFAULT_AES_PATH, Netlist, load_aes_circuit


_SETS = {"toy": (0, 64, 64, 16), "G-256": (1, 4096, 4096, 438), "GA-256": (2, 4096, 4096, 438)}


@dataclass(frozen=True)
class Params:
    """Construct a named set; GA-256 validates the circuit at construction."""

    name: str
    aes_path: InitVar[str | Path | None] = None
    param_id: int = field(init=False)
    n: int = field(init=False)
    m: int = field(init=False)
    T: int = field(init=False)
    aes: Netlist | None = field(init=False, repr=False)

    def __post_init__(self, aes_path):
        if self.name not in _SETS:
            raise ValueError(f"unknown parameter set: {self.name!r}")
        for attr, value in zip(("param_id", "n", "m", "T"), _SETS[self.name]):
            object.__setattr__(self, attr, value)
        if self.param_id == 2:
            aes = load_aes_circuit(DEFAULT_AES_PATH if aes_path is None else aes_path)
        elif aes_path is not None:
            raise ValueError("only GA-256 accepts an AES circuit path")
        else:
            aes = None
        object.__setattr__(self, "aes", aes)

    @property
    def W(self) -> int:
        return self.n + self.P

    @property
    def P(self) -> int:
        return 256 if self.aes is not None else 0

    @property
    def A(self) -> int:
        return self.m + (AES_ANDS if self.aes is not None else 0)

    @property
    def O(self) -> int:
        return self.m + self.P
