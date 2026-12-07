"""Test how a transaction is handed to the client."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Optional

import pytest

from execution_testing.base_types import Bytes, Hash

from .. import harness
from ..harness import LANES, SENT_AS_PEER, PoolClient
from ..plugin import PoolReport

RAW = Bytes(b"\x06" + bytes(40))


def transaction_hash(raw: bytes) -> Hash:
    """
    Name a transaction as a fork may: not by the hash of its bytes, so a
    path that still hashes the bytes names another transaction.
    """
    return Hash(Bytes(b"fork" + bytes(raw)).keccak256())


class FakeSender:
    """A peer that records what it is told to send."""

    def __init__(
        self, observing: bool = True, error: Optional[Exception] = None
    ) -> None:
        self.observing = observing
        self.error = error
        self.sent: List[List[bytes]] = []
        self.closed = False

    def send_transactions(self, transactions: List[bytes]) -> None:
        """Record `transactions`, or raise the error this peer was given."""
        if self.error is not None:
            self.observing = False
            raise self.error
        self.sent.append(list(transactions))

    def close(self) -> None:
        """Record the close."""
        self.closed = True


def lane_client(lane: str, *to_dial: FakeSender) -> Any:
    """Return a `PoolClient` with no container that dials `to_dial`."""
    client: Any = PoolClient.__new__(PoolClient)
    client.lane = lane
    client.sender = None
    client.senders = []
    client.submissions = []
    client.transaction_hash = transaction_hash
    client.observer = None
    client.rpc_sent = []
    dials = list(to_dial)
    client._dial = lambda: dials.pop(0)
    client._send_once = lambda raw: (
        client.rpc_sent.append(raw) or {"result": "0xab"}
    )
    client.client = SimpleNamespace(stop=lambda: None)
    return client


def test_rpc_lane_sends_over_rpc_and_dials_no_sender() -> None:
    """The default lane never opens a second peer."""
    client = lane_client("rpc")
    submission = client.submit(RAW)
    assert client.rpc_sent == [RAW]
    assert submission.reply == "0xab" and submission.error is None
    assert submission.hash == transaction_hash(RAW)
    assert submission.lane == "rpc"
    assert client.senders == []


def test_peer_lane_sends_in_full_from_one_sender() -> None:
    """Two transactions go out from the same second peer, not over RPC."""
    sender = FakeSender()
    client = lane_client("peer", sender)
    first, second = client.submit(RAW), client.submit(RAW + b"\x01")
    assert sender.sent == [[RAW], [RAW + b"\x01"]]
    assert client.rpc_sent == []
    assert first.reply == second.reply == SENT_AS_PEER
    assert first.lane == second.lane == "peer"
    assert client.senders == [sender]


def test_peer_lane_redials_a_dropped_sender() -> None:
    """A sender the client dropped is closed, kept and replaced."""
    dropped, fresh = FakeSender(), FakeSender()
    client = lane_client("peer", dropped, fresh)
    client.submit(RAW)
    dropped.observing = False
    client.submit(RAW + b"\x01")
    assert dropped.closed and fresh.sent == [[RAW + b"\x01"]]
    assert client.senders == [dropped, fresh]


def test_peer_lane_sends_once_more_when_the_write_fails() -> None:
    """A write to a connection the client just closed is retried once."""
    broken, fresh = FakeSender(error=BrokenPipeError()), FakeSender()
    client = lane_client("peer", broken, fresh)
    submission = client.submit(RAW)
    assert fresh.sent == [[RAW]] and submission.error is None


def test_peer_lane_records_a_send_that_fails_twice() -> None:
    """Two failed writes are a failed send, not a reply."""
    client = lane_client(
        "peer",
        FakeSender(error=BrokenPipeError("gone")),
        FakeSender(error=BrokenPipeError("gone again")),
    )
    submission = client.submit(RAW)
    assert submission.reply is None
    assert submission.failed is not None and "gone again" in submission.failed
    assert submission.error is None


def test_close_closes_the_sender() -> None:
    """The second peer does not outlive the client."""
    sender = FakeSender()
    client = lane_client("peer", sender)
    client.submit(RAW)
    client.close()
    assert sender.closed


def test_unknown_lane_is_refused() -> None:
    """A lane that is not one of `LANES` starts no client."""
    assert LANES == ("rpc", "peer")
    with pytest.raises(ValueError, match="lane is 'gossip'"):
        PoolClient(None, None, None, None, None, "gossip", 1, b"")  # type: ignore


@pytest.mark.parametrize("lane", LANES)
def test_table_names_the_lane(tmp_path: Path, lane: str) -> None:
    """The table says how its transactions were submitted."""
    report = PoolReport(tmp_path, ["geth"], lane, 8.0)
    report.close()
    first = (tmp_path / "table.md").read_text().splitlines()[0]
    assert first.endswith(f"Submitted by: {lane}.")


def test_the_sender_is_never_the_observer() -> None:
    """A client does not announce a transaction to the peer it came from."""
    observer, sender = FakeSender(), FakeSender()
    client = lane_client("peer", sender)
    client.observer = observer
    client.submit(RAW)
    assert client.sender is sender and sender is not observer
    assert sender.sent == [[RAW]] and observer.sent == []


def rpc_raising(error: Exception) -> Any:
    """Return an RPC-lane client whose one send raises `error`."""
    client = lane_client("rpc")

    def send(_raw: bytes) -> None:
        raise error

    client._send_once = send
    return client


def test_a_client_refusal_is_its_answer() -> None:
    """An error the client sent back is recorded as its answer."""
    client = lane_client("rpc")
    refusal = {"error": {"code": -32000, "message": "nonce too low"}}
    client._send_once = lambda _raw: refusal
    submission = client.submit(RAW)
    assert submission.error and "nonce too low" in submission.error
    assert submission.failed is None and submission.reply is None


NOT_JSON = object()


class FakeResponse:
    """What `requests.post` returned."""

    def __init__(self, body: Any, status: int = 200) -> None:
        self.body = body
        self.status = status

    def raise_for_status(self) -> None:
        """Raise for a status that is no success."""
        if self.status >= 400:
            raise harness.requests.HTTPError(f"status {self.status}")

    def json(self) -> Any:
        """Return the body, if it is JSON."""
        if self.body is NOT_JSON:
            raise ValueError("no JSON")
        return self.body


def posting(monkeypatch: pytest.MonkeyPatch, *replies: Any) -> Any:
    """Return a client whose HTTP posts are answered by `replies`."""
    client: Any = PoolClient.__new__(PoolClient)
    client.lane = "rpc"
    client.submissions = []
    client.transaction_hash = transaction_hash
    client.client = SimpleNamespace(ip="10.0.0.9")
    client.posts = []
    answers = list(replies)

    def post(url: str, json: Any, timeout: float) -> FakeResponse:
        client.posts.append((url, json, timeout))
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, FakeResponse):
            return answer
        return FakeResponse(answer)

    monkeypatch.setattr(harness.requests, "post", post)
    return client


def test_a_transaction_is_posted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A lost reply is a failed send: a second copy would be refused."""
    lost = harness.requests.ConnectionError("reset")
    client = posting(monkeypatch, lost, {"id": 1, "result": "0xab"})
    submission = client.submit(RAW)
    assert submission.failed and "reset" in submission.failed
    assert submission.reply is None and submission.error is None
    ((url, body, timeout),) = client.posts
    assert timeout == harness.SEND_TIMEOUT
    taken = posting(monkeypatch, {"id": 1, "result": "0xab"})
    assert taken.submit(RAW).reply == "0xab"
    assert url == "http://10.0.0.9:8545"
    assert body["method"] == "eth_sendRawTransaction"
    assert body["params"] == ["0x" + bytes(RAW).hex()]


REFUSAL = {"code": -32000, "message": "nonce too low"}


@pytest.mark.parametrize(
    "reply",
    [
        {"id": 1, "error": REFUSAL},
        # JSON-RPC 1.0 style, and a refusal sent with an HTTP error.
        {"id": 1, "error": REFUSAL, "result": None},
        FakeResponse({"id": 1, "error": REFUSAL}, status=400),
    ],
)
def test_a_refusal_is_one_however_it_is_sent(
    monkeypatch: pytest.MonkeyPatch, reply: Any
) -> None:
    """What the client says against a transaction is its answer."""
    submission = posting(monkeypatch, reply).submit(RAW)
    assert submission.error and "nonce too low" in submission.error
    assert submission.reply is None and submission.failed is None


def test_a_bare_http_error_is_a_failed_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A status with no JSON-RPC answer says nothing of the transaction."""
    reply = FakeResponse(NOT_JSON, status=502)
    submission = posting(monkeypatch, reply).submit(RAW)
    assert submission.failed and "status 502" in submission.failed
    assert submission.reply is None and submission.error is None


@pytest.mark.parametrize(
    "body",
    [
        [],
        {},
        {"id": 1},
        {"id": 1, "result": "0xab", "error": REFUSAL},
        # Neither taken nor refused, and an answer to another request.
        {"id": 1, "result": None},
        {"id": 1, "error": None},
        {"id": 2, "result": "0xab"},
    ],
)
def test_a_reply_that_is_no_answer_is_a_failed_send(
    monkeypatch: pytest.MonkeyPatch, body: Any
) -> None:
    """Neither a hash nor a refusal is read into a malformed reply."""
    submission = posting(monkeypatch, body).submit(RAW)
    assert submission.failed and "not a JSON-RPC reply" in submission.failed
    assert submission.reply is None and submission.error is None


def test_a_send_that_never_arrived_is_no_answer() -> None:
    """A transport failure is recorded as a failed send, not a refusal."""
    submission = rpc_raising(ConnectionError("refused")).submit(RAW)
    assert submission.failed and "refused" in submission.failed
    assert submission.error is None


def test_what_a_client_did_not_take_is_counted_by_its_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refusals and lost sends are told apart; what was taken is left out."""
    lost = harness.requests.ConnectionError("reset")
    refusal = {"id": 1, "error": REFUSAL}
    taken = {"id": 1, "result": "0xab"}
    client = posting(monkeypatch, refusal, refusal, lost, taken)
    for number in range(4):
        client.submit(RAW + bytes([number]))
    counts = client.not_taken()
    assert sorted(counts.values()) == [1, 2]
    (refused,) = [why for why in counts if why.startswith("refused: ")]
    assert "nonce too low" in refused and counts[refused] == 2
    (never,) = [why for why in counts if why.startswith("never arrived: ")]
    assert "reset" in never


def test_the_observer_is_told_how_the_fork_names_transactions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The peer a client dials is given the client's hash function."""
    given: dict[str, Any] = {}

    class DialedError(Exception):
        """Raised in place of dialing."""

    def record(**arguments: Any) -> None:
        given.update(arguments)
        raise DialedError

    monkeypatch.setattr(harness, "GossipPeer", record)
    client = lane_client("rpc")
    del client._dial
    client.chain_id = 1
    client.client = SimpleNamespace(
        enode=lambda: SimpleNamespace(port=30303, id="00" * 64),
        ip="127.0.0.1",
    )
    with pytest.raises(DialedError):
        client._dial()
    assert given["transaction_hash"] is transaction_hash
