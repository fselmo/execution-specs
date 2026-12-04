"""Stubs and sample transactions shared by the peer and protocol tests."""

from typing import Any, Dict, List, Tuple

import ethereum_rlp as eth_rlp
from ethereum_types.numeric import Uint

from ..rlpx import RLPxError

UNDIALED_PEER_ARGUMENTS: Dict[str, Any] = {
    "host": "127.0.0.1",
    "port": 30303,
    "remote_public_key": b"\x00" * 64,
    "private_key": b"\x01" * 32,
    "network_id": 1,
}
"""Constructor arguments of a peer that is never dialed for real."""

LEGACY_TRANSACTION = eth_rlp.encode(
    [Uint(1), Uint(2), b"\x03" * 20, Uint(4), b""]
)
"""Bytes shaped like a legacy transaction: an RLP list."""

TYPED_TRANSACTION = b"\x06" + eth_rlp.encode([Uint(1), b"\x07" * 20])
"""Bytes shaped like a typed transaction: a type byte and a payload."""

OTHER_TYPED_TRANSACTION = b"\x02" + eth_rlp.encode([Uint(9)])
"""A second typed transaction, of another type."""


class RecordingSession:
    """A session that keeps what was written instead of sending it."""

    def __init__(self) -> None:
        """Start with nothing written."""
        self.messages: List[Tuple[int, bytes]] = []

    def write_message(self, code: int, payload: bytes) -> None:
        """Record one message."""
        self.messages.append((code, payload))


class FailingSession:
    """A session whose socket dies on every write."""

    def write_message(self, code: int, payload: bytes) -> None:
        """Fail the way a closed socket fails `sendall`."""
        del code, payload
        raise OSError(32, "Broken pipe")


class RefusingSession:
    """A session that refuses every message before sending any of it."""

    def write_message(self, code: int, payload: bytes) -> None:
        """Fail the way a frame over the size limit is refused."""
        del code, payload
        raise RLPxError("frame exceeds what a frame header can express")
