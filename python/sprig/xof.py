"""The domain-separated SHAKE256 function of §3."""

from hashlib import shake_256
from typing import Iterable


KEYGEN, GRAPH, AESPT, MSG, SIGNSEED, TAPE, COMMIT, CHALLENGE = range(1, 9)


class ShakeStream:
    """Read forward; hashlib returns a prefix rather than consuming output."""

    def __init__(self, xof):
        self._xof = xof
        self._prefix = b""
        self._offset = 0

    def read(self, size: int) -> bytes:
        end = self._offset + size
        if end > len(self._prefix):
            self._prefix = self._xof.digest(max(end, 256, 2 * len(self._prefix)))
        result = self._prefix[self._offset:end]
        self._offset = end
        return result


def H(param_id: int, tag: int, data: bytes | Iterable[bytes], length: int | None = None):
    """A sequence of byte strings denotes concatenation, with no framing."""
    xof = shake_256(b"SPRIG-v0" + bytes((param_id, tag)))
    for part in ((data,) if isinstance(data, bytes) else data):
        xof.update(part)
    return ShakeStream(xof) if length is None else xof.digest(length)
