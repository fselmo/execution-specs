"""Tests for the transaction gossip peer."""

import copy
import logging
import pickle
import socket
import sys
import threading
import time
from types import SimpleNamespace
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Sequence,
    Tuple,
    cast,
)

import ethereum_rlp as eth_rlp
import pytest
from ethereum_types.numeric import Uint

from execution_testing.base_types import Bytes, Hash
from execution_testing.test_types import EOA, Frame, Transaction

from .. import gossip as gossip_module
from ..gossip import (
    SIGHTING_CODES,
    STALL_MINIMUM,
    GossipPeer,
    ObserverBlindError,
    ObserverDeadError,
    SessionEnd,
    UndecodableMessage,
    _WatchedSession,
    transaction_hash,
    transaction_type,
)
from ..peer import MockPeer
from ..protocol import (
    ETH_PROTOCOLS,
    EthVersion,
    MessageCode,
    ProtocolError,
    TransactionAnnouncement,
    decode_get_pooled_transactions,
    decode_new_pooled_transaction_hashes,
    decode_pooled_transactions,
    decode_transactions,
    encode_get_pooled_transactions,
    encode_new_pooled_transaction_hashes,
    encode_pooled_transactions,
    encode_transactions,
)
from ..rlpx import RLPxError, RLPxSession, UndecompressableMessageError
from .stubs import LEGACY_TRANSACTION as LEGACY
from .stubs import OTHER_TYPED_TRANSACTION as OTHER
from .stubs import TYPED_TRANSACTION as TYPED
from .stubs import (
    UNDIALED_PEER_ARGUMENTS,
    FailingSession,
    RecordingSession,
    RefusingSession,
)

PROMPTLY = 2.0
"""
Seconds within which a wait that was woken returns. The waits below are
given `LONG_TIMEOUT`, so one that sleeps to its deadline fails.
"""

LONG_TIMEOUT = 10.0


def _unconnected(**overrides: Any) -> GossipPeer:
    """Return a peer that is never dialed and has no session yet."""
    peer = GossipPeer(**(UNDIALED_PEER_ARGUMENTS | overrides))
    peer.protocol = ETH_PROTOCOLS[EthVersion.ETH_69]
    return peer


def _observe(peer: GossipPeer, session: Any) -> None:
    """
    Make `session` the one the peer observes, with no loop reading it.

    A peer that already observes keeps its generation: the session is
    swapped in place.
    """
    peer._session = cast(RLPxSession, session)
    if peer.observing:
        with peer._gossip:
            peer._observed = peer._session
    else:
        peer._begin_observing()


def _peer(**overrides: Any) -> Tuple[GossipPeer, RecordingSession]:
    """Return an undialed peer observing its recording session."""
    peer = _unconnected(**overrides)
    session = RecordingSession()
    _observe(peer, session)
    return peer, session


def _handle(
    peer: GossipPeer, session: RecordingSession, code: int, data: bytes
) -> None:
    """Deliver one message from the client to the peer."""
    peer._handle(cast(RLPxSession, session), code, data)


def _announcement(*transactions: bytes) -> bytes:
    """Return the client's announcement of `transactions`."""
    return encode_new_pooled_transaction_hashes(
        [
            TransactionAnnouncement(
                transaction_type=transaction_type(tx),
                size=len(tx),
                hash=transaction_hash(tx),
            )
            for tx in transactions
        ]
    )


def _until(condition: Callable[[], Any], what: str) -> None:
    """Wait for `condition`, which another thread makes true."""
    deadline = time.monotonic() + LONG_TIMEOUT
    while not condition():
        assert time.monotonic() < deadline, f"never happened: {what}"
        time.sleep(0.002)


def _later(delay: float, call: Callable[..., None], *arguments: Any) -> None:
    """Run `call` on another thread after `delay` seconds."""
    threading.Timer(delay, call, arguments).start()


FRAMEWORK_TRANSACTIONS = {
    "legacy": lambda: Transaction(
        to=0x1234, gas_limit=21_000
    ).with_signature_and_sender(),
    "eip1559": lambda: Transaction(
        ty=2,
        to=0x1234,
        gas_limit=21_000,
        max_fee_per_gas=7,
        max_priority_fee_per_gas=1,
    ).with_signature_and_sender(),
    "frame": lambda: Transaction(sender=EOA(key=1), frames=[Frame()]),
}
"""Transactions the framework builds, encodes and hashes on its own."""


class TestHelpers:
    """The hash and type of a transaction in its canonical bytes."""

    @pytest.mark.parametrize(
        "build",
        FRAMEWORK_TRANSACTIONS.values(),
        ids=FRAMEWORK_TRANSACTIONS.keys(),
    )
    def test_hash_and_type_match_the_framework(
        self, build: Callable[[], Transaction]
    ) -> None:
        """The framework's own hash and type are the independent vector."""
        transaction = build()
        encoded = bytes(transaction.rlp())
        assert transaction_type(encoded) == transaction.ty
        if transaction.frames is None:
            # A fork names a frame transaction as it sees fit, not
            # always by the hash of its bytes: a peer is given that
            # function.
            assert transaction_hash(encoded) == transaction.hash

    def test_an_empty_transaction_has_no_type(self) -> None:
        """Empty bytes are refused by name, not with an `IndexError`."""
        with pytest.raises(ValueError, match="empty byte string"):
            transaction_type(b"")


class TestSightings:
    """What the client announced or sent, and when it was first seen."""

    def test_full_transactions_are_sighted(self) -> None:
        """A Transactions message records each transaction as sent."""
        peer, session = _peer()
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([LEGACY, TYPED]),
        )
        assert set(peer.snapshot().sightings) == {
            transaction_hash(LEGACY),
            transaction_hash(TYPED),
        }
        sighting = peer.sighting(transaction_hash(TYPED))
        assert sighting is not None and not sighting.announced
        assert session.messages == []
        assert peer.statistics.transcript == ["transactions: 2 in full"]

    def test_announcement_is_sighted_and_fetched(self) -> None:
        """Every announced hash is recorded and requested."""
        peer, session = _peer()
        hashes = [transaction_hash(TYPED), transaction_hash(LEGACY)]
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED, LEGACY),
        )
        for announced in hashes:
            sighting = peer.sighting(announced)
            assert sighting is not None and sighting.announced
        ((code, payload),) = session.messages
        assert code == MessageCode.GET_POOLED_TRANSACTIONS
        assert decode_get_pooled_transactions(payload) == (1, hashes)
        assert not peer.was_served(hashes[0])

        _handle(
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [TYPED]),
        )
        assert peer.was_served(hashes[0])
        assert not peer.was_served(hashes[1])
        assert peer.snapshot().served == {hashes[0]: TYPED}
        assert peer.statistics.transcript == [
            "announcement of 2 hashes",
            "request 1: 2 pooled transactions",
            "request 1 -> 1 transactions",
        ]
        # No `fetch` call waits on a request the peer made by itself.
        assert peer._awaited == {}
        assert peer._unanswered == {}

    def test_a_failed_fetch_of_an_announcement_ends_the_session(self) -> None:
        """An error that is not a decoding error is not swallowed."""
        peer, _ = _peer()
        _observe(peer, FailingSession())
        with pytest.raises(OSError, match="Broken pipe"):
            peer._handle(
                peer._live_session(),
                MessageCode.NEW_POOLED_TRANSACTION_HASHES,
                _announcement(TYPED),
            )
        assert peer.snapshot().undecodable == []
        assert peer._unanswered == {}

    def test_each_fetch_has_its_own_request_id(self) -> None:
        """Request identifiers count up from 1."""
        peer, session = _peer()
        for transaction in (TYPED, LEGACY, OTHER):
            _handle(
                peer,
                session,
                MessageCode.NEW_POOLED_TRANSACTION_HASHES,
                _announcement(transaction),
            )
        assert [
            decode_get_pooled_transactions(payload)[0]
            for _, payload in session.messages
        ] == [1, 2, 3]

    def test_an_empty_announcement_is_not_fetched(self) -> None:
        """Announcing nothing leaves nothing to request."""
        peer, session = _peer()
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(),
        )
        assert session.messages == []
        assert peer.statistics.transcript == ["announcement of 0 hashes"]

    def test_announcement_not_fetched_when_disabled(self) -> None:
        """With fetching off the peer only records the announcement."""
        peer, session = _peer(fetch_announced=False)
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        assert peer.sighting(transaction_hash(TYPED)) is not None
        assert session.messages == []

    def test_first_sighting_is_kept(self) -> None:
        """A later full send does not replace an earlier announcement."""
        peer, session = _peer(fetch_announced=False)
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        first = peer.sighting(transaction_hash(TYPED))
        assert first is not None
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([TYPED]),
        )
        assert peer.sighting(transaction_hash(TYPED)) is first

    def test_a_sighting_is_timed_on_the_monotonic_clock(self) -> None:
        """`at` falls between two readings taken around the message."""
        peer, session = _peer()
        before = time.monotonic()
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([TYPED]),
        )
        after = time.monotonic()
        sighting = peer.sighting(transaction_hash(TYPED))
        assert sighting is not None
        assert before <= sighting.at <= after

    def test_an_unseen_hash_has_no_sighting(self) -> None:
        """Nothing is reported for a hash the client never mentioned."""
        peer, _ = _peer()
        assert peer.sighting(transaction_hash(TYPED)) is None
        assert not peer.was_served(transaction_hash(TYPED))

    def test_wait_for_times_out_on_silence(self) -> None:
        """No sighting within the timeout is reported as `None`."""
        peer, _ = _peer()
        assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None

    def test_wait_for_is_woken_by_a_later_sighting(self) -> None:
        """A sighting that arrives while waiting ends the wait at once."""
        peer, session = _peer()
        _later(
            0.05,
            _handle,
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([TYPED]),
        )
        started = time.monotonic()
        sighting = peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY
        assert sighting is not None
        assert sighting is peer.sighting(transaction_hash(TYPED))
        assert not sighting.announced


def _fork_hash(transaction: bytes) -> Hash:
    """Name a transaction as a fork may: not by the hash of its bytes."""
    return Hash(Bytes(b"fork" + bytes(transaction)).keccak256())


class TestForkHash:
    """A peer told how its fork names transactions names them that way."""

    def test_what_the_client_sends_is_named_by_the_fork(self) -> None:
        """Sightings and replies are keyed by the fork's hash."""
        peer, session = _peer(transaction_hash=_fork_hash)
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([TYPED]),
        )
        assert set(peer.snapshot().sightings) == {_fork_hash(TYPED)}
        _handle(
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(999, [LEGACY]),
        )
        assert set(peer.snapshot().unasked) == {_fork_hash(LEGACY)}

    def test_a_fetch_by_the_fork_hash_is_served(self) -> None:
        """The reply to a fetch is matched by the fork's hash."""
        peer = _unconnected(transaction_hash=_fork_hash)
        session = _ClientSession(peer, [])
        session.held = {_fork_hash(tx): tx for tx in (TYPED, LEGACY)}
        _observe(peer, session)
        wanted = _fork_hash(TYPED)
        assert peer.fetch([wanted], timeout=1) == [TYPED]
        assert peer.snapshot().served == {wanted: TYPED}
        # A reply holding a transaction that was not asked for.
        session.held[_fork_hash(LEGACY)] = TYPED
        peer.fetch([_fork_hash(LEGACY)], timeout=1)
        assert set(peer.snapshot().unasked) == {wanted}

    def test_what_the_peer_offers_is_named_by_the_fork(self) -> None:
        """Announcements carry the fork's hash, and it is what is served."""
        peer, session = _peer(transaction_hash=_fork_hash)
        peer.announce_transactions([TYPED])
        ((_, payload),) = session.messages
        (announcement,) = decode_new_pooled_transaction_hashes(payload)
        assert announcement.hash == _fork_hash(TYPED)
        session.messages.clear()
        _handle(
            peer,
            session,
            MessageCode.GET_POOLED_TRANSACTIONS,
            encode_get_pooled_transactions(7, [_fork_hash(TYPED)]),
        )
        ((_, payload),) = session.messages
        assert decode_pooled_transactions(payload) == (7, [TYPED])


class _ClientSession(RecordingSession):
    """A session whose client answers each GetPooledTransactions at once."""

    def __init__(self, peer: GossipPeer, held: Sequence[bytes]) -> None:
        """Hold `held`, the transactions the client's pool has."""
        super().__init__()
        self.peer = peer
        self.held = {transaction_hash(tx): tx for tx in held}

    def write_message(self, code: int, payload: bytes) -> None:
        """Record the message, then deliver the client's reply to it."""
        super().write_message(code, payload)
        if code == MessageCode.GET_POOLED_TRANSACTIONS:
            request_id, hashes = decode_get_pooled_transactions(payload)
            self.peer._handle(
                cast(RLPxSession, self),
                MessageCode.POOLED_TRANSACTIONS,
                encode_pooled_transactions(
                    request_id,
                    [self.held[wanted] for wanted in hashes],
                ),
            )


def _peer_of_client(*held: bytes) -> Tuple[GossipPeer, _ClientSession]:
    """Return a peer connected to a client whose pool holds `held`."""
    peer = _unconnected()
    session = _ClientSession(peer, held)
    _observe(peer, session)
    return peer, session


class TestFetch:
    """Requests this peer makes, and the replies it counts as served."""

    def test_fetch_returns_what_the_client_returned(self) -> None:
        """The reply to the request is returned and recorded as served."""
        peer, session = _peer_of_client(TYPED, LEGACY)
        hashes = [transaction_hash(LEGACY), transaction_hash(TYPED)]
        assert peer.fetch(hashes, timeout=1) == [LEGACY, TYPED]
        ((code, payload),) = session.messages
        assert code == MessageCode.GET_POOLED_TRANSACTIONS
        assert decode_get_pooled_transactions(payload) == (1, hashes)
        assert peer.snapshot().served == {hashes[0]: LEGACY, hashes[1]: TYPED}
        assert peer.statistics.transcript == [
            "request 1: 2 pooled transactions",
            "request 1 -> 2 transactions",
        ]
        assert peer._awaited == {}
        assert peer._unanswered == {}

    def test_each_fetch_is_answered_by_its_own_reply(self) -> None:
        """Request identifiers count up, and each reply finds its call."""
        peer, session = _peer_of_client(TYPED, LEGACY)
        assert peer.fetch([transaction_hash(TYPED)], timeout=1) == [TYPED]
        assert peer.fetch([transaction_hash(LEGACY)], timeout=1) == [LEGACY]
        assert [
            decode_get_pooled_transactions(payload)[0]
            for _, payload in session.messages
        ] == [1, 2]

    def test_replies_out_of_order_reach_their_own_fetch(self) -> None:
        """Two fetches in flight are each given the reply to their id."""
        peer, session = _peer()
        fetched: Dict[bytes, List[bytes] | None] = {}

        def fetch(transaction: bytes) -> None:
            fetched[transaction] = peer.fetch(
                [transaction_hash(transaction)], timeout=LONG_TIMEOUT
            )

        callers = []
        for in_flight, transaction in enumerate((TYPED, LEGACY), start=1):
            callers.append(threading.Thread(target=fetch, args=(transaction,)))
            callers[-1].start()
            # Request 1 asks for TYPED and request 2 for LEGACY.
            deadline = time.monotonic() + LONG_TIMEOUT
            while len(session.messages) < in_flight:
                assert time.monotonic() < deadline
                time.sleep(0.001)
        for request_id, transaction in ((2, LEGACY), (1, TYPED)):
            _handle(
                peer,
                session,
                MessageCode.POOLED_TRANSACTIONS,
                encode_pooled_transactions(request_id, [transaction]),
            )
        for caller in callers:
            caller.join(timeout=LONG_TIMEOUT)
        assert fetched == {TYPED: [TYPED], LEGACY: [LEGACY]}

    def test_fetch_is_woken_by_a_later_reply(self) -> None:
        """A reply that arrives while waiting ends the wait at once."""
        peer, session = _peer()
        _later(
            0.05,
            _handle,
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [TYPED]),
        )
        started = time.monotonic()
        fetched = peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY
        assert fetched == [TYPED]

    def test_an_empty_reply_is_an_answer(self) -> None:
        """A client holding none of the hashes answers with an empty list."""
        peer, session = _peer()
        _later(
            0.05,
            _handle,
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, []),
        )
        started = time.monotonic()
        fetched = peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY
        assert fetched == []

    def test_fetch_times_out_on_silence(self) -> None:
        """No reply is `None`; a reply after the timeout is still served."""
        peer, session = _peer()
        wanted = transaction_hash(TYPED)
        assert peer.fetch([wanted], timeout=0.01) is None
        assert not peer.was_served(wanted)
        assert peer._awaited == {}
        assert peer._unanswered == {1: frozenset([wanted])}
        _handle(
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [TYPED]),
        )
        assert peer.was_served(wanted)

    def test_a_request_that_was_not_sent_awaits_nothing(self) -> None:
        """
        A write the socket fails ends the session and leaves no request
        behind; the caller is told the observer died, not handed the
        raw `OSError`.
        """
        peer, _ = _peer()
        _observe(peer, FailingSession())
        with pytest.raises(ObserverDeadError, match="request failed") as dead:
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert isinstance(dead.value.__cause__, OSError)
        assert "Broken pipe" in dead.value.end.reason
        assert dead.value.end is peer.session_end()
        assert not peer.observing
        assert peer._awaited == {}
        assert peer._unanswered == {}

    def test_a_request_the_session_refused_awaits_nothing(self) -> None:
        """
        A write refused before anything was sent raises as it is, leaves
        no request behind and keeps the session.
        """
        peer, _ = _peer()
        _observe(peer, RefusingSession())
        with pytest.raises(RLPxError, match="frame exceeds"):
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert peer.observing
        assert peer._awaited == {}
        assert peer._unanswered == {}

    @pytest.mark.parametrize(
        "reply",
        [
            pytest.param(eth_rlp.encode([Uint(1), [b""]]), id="its-own-id"),
            pytest.param(b"\xff", id="no-readable-id"),
        ],
    )
    def test_an_undecodable_reply_ends_the_fetch(self, reply: bytes) -> None:
        """It raises at once: the client did answer, unreadably."""
        peer, session = _peer()
        _later(
            0.05,
            _handle,
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            reply,
        )
        started = time.monotonic()
        with pytest.raises(ProtocolError, match="reply to request 1"):
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY
        assert peer.snapshot().undecodable == [
            UndecodableMessage(
                code=MessageCode.POOLED_TRANSACTIONS,
                reason="malformed PooledTransactions message",
            )
        ]
        assert peer._awaited == {}

    def test_an_undecodable_reply_answers_only_its_request(self) -> None:
        """A malformed reply naming request 2 leaves request 1 waiting."""
        peer, session = _peer()
        _later(
            0.02,
            _handle,
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            eth_rlp.encode([Uint(2), [b""]]),
        )
        assert peer.fetch([transaction_hash(TYPED)], timeout=0.2) is None
        assert set(peer._unanswered) == {1}

    def test_an_undecodable_reply_uses_up_its_request(self) -> None:
        """A good reply after a malformed one is no longer asked for."""
        peer, session = _peer()
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        for reply in (
            eth_rlp.encode([Uint(1), [b""]]),
            encode_pooled_transactions(1, [TYPED]),
        ):
            _handle(peer, session, MessageCode.POOLED_TRANSACTIONS, reply)
        assert not peer.was_served(transaction_hash(TYPED))

    def test_an_unreadable_reply_leaves_a_delivered_one_alone(self) -> None:
        """A reply a fetch has yet to pick up is not replaced."""
        peer, session = _peer()
        peer._awaited[1] = [TYPED]
        _handle(peer, session, MessageCode.POOLED_TRANSACTIONS, b"\xff")
        assert peer._awaited == {1: [TYPED]}

    def test_undecodable_gossip_of_another_kind_ends_no_fetch(self) -> None:
        """Only a reply can be the answer a fetch waits on."""
        peer, session = _peer()
        peer._awaited[1] = None
        _handle(peer, session, MessageCode.TRANSACTIONS, b"\xff")
        assert peer._awaited == {1: None}

    def test_only_what_was_asked_for_counts_as_served(self) -> None:
        """A transaction the request did not name is kept apart."""
        peer, session = _peer()
        _later(
            0.02,
            _handle,
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [OTHER, TYPED]),
        )
        asked = transaction_hash(TYPED)
        assert peer.fetch([asked], timeout=LONG_TIMEOUT) == [TYPED]
        assert not peer.was_served(transaction_hash(OTHER))
        records = peer.snapshot()
        assert records.served == {asked: TYPED}
        assert records.unasked == {transaction_hash(OTHER): OTHER}
        assert peer.statistics.transcript == [
            "request 1: 1 pooled transactions",
            "request 1 -> 1 transactions, 1 more not asked for",
        ]

    def test_a_reply_to_another_request_is_not_this_fetch(self) -> None:
        """Only the reply carrying the request's identifier is returned."""
        peer, session = _peer()
        _later(
            0.02,
            _handle,
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(2, [TYPED]),
        )
        assert peer.fetch([transaction_hash(TYPED)], timeout=0.2) is None
        assert not peer.was_served(transaction_hash(TYPED))

    def test_an_unrequested_reply_is_not_served(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """PooledTransactions nobody asked for is noted and dropped."""
        peer, session = _peer()
        with caplog.at_level(logging.WARNING):
            _handle(
                peer,
                session,
                MessageCode.POOLED_TRANSACTIONS,
                encode_pooled_transactions(999, [TYPED]),
            )
        assert peer.snapshot().served == {}
        assert peer.statistics.transcript == [
            "unrequested reply 999 (1 transactions) ignored"
        ]
        assert "request 999" in caplog.text

    def test_a_request_is_answered_once(self) -> None:
        """A second reply to an answered request is unrequested."""
        peer, session = _peer_of_client(TYPED)
        assert peer.fetch([transaction_hash(TYPED)], timeout=1) == [TYPED]
        _handle(
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [LEGACY]),
        )
        assert set(peer.snapshot().served) == {transaction_hash(TYPED)}


SENDS = {
    "send": GossipPeer.send_transactions,
    "announce": GossipPeer.announce_transactions,
}
"""The two ways this peer hands transactions to the client."""


class TestServing:
    """What this peer hands the client, and what it then serves."""

    def test_send_transactions(self) -> None:
        """Transactions are written in full."""
        peer, session = _peer()
        peer.send_transactions([LEGACY, TYPED])
        ((code, payload),) = session.messages
        assert code == MessageCode.TRANSACTIONS
        assert decode_transactions(payload) == [LEGACY, TYPED]
        assert peer.statistics.transcript == ["sent 2 transactions in full"]

    @pytest.mark.parametrize("send", SENDS.values(), ids=SENDS.keys())
    def test_a_transaction_is_held_before_the_client_hears_of_it(
        self, send: Callable[[GossipPeer, Sequence[bytes]], None]
    ) -> None:
        """A client that asks while the write is still under way is served."""
        peer = _unconnected()
        asked = encode_get_pooled_transactions(7, [transaction_hash(TYPED)])

        class _AsksAtOnce(RecordingSession):
            """A client whose request arrives before the write returns."""

            def write_message(self, code: int, payload: bytes) -> None:
                """Record the message; answer a hand-over by asking."""
                super().write_message(code, payload)
                if code != MessageCode.POOLED_TRANSACTIONS:
                    _handle(
                        peer, self, MessageCode.GET_POOLED_TRANSACTIONS, asked
                    )

        session = _AsksAtOnce()
        _observe(peer, session)
        send(peer, [TYPED])
        code, payload = session.messages[-1]
        assert code == MessageCode.POOLED_TRANSACTIONS
        assert decode_pooled_transactions(payload) == (7, [TYPED])

    def test_announce_transactions(self) -> None:
        """Each transaction is announced by its type, size and hash."""
        peer, session = _peer()
        peer.announce_transactions([TYPED, LEGACY])
        ((code, payload),) = session.messages
        assert code == MessageCode.NEW_POOLED_TRANSACTION_HASHES
        assert decode_new_pooled_transaction_hashes(payload) == [
            TransactionAnnouncement(
                transaction_type=6,
                size=len(TYPED),
                hash=transaction_hash(TYPED),
            ),
            TransactionAnnouncement(
                transaction_type=0,
                size=len(LEGACY),
                hash=transaction_hash(LEGACY),
            ),
        ]
        assert peer.statistics.transcript == ["announced 2 hashes"]

    @pytest.mark.parametrize("version", sorted(ETH_PROTOCOLS))
    def test_announcement_follows_the_negotiated_version(
        self, version: EthVersion
    ) -> None:
        """Only an eth/72 announcement ends with the cell mask."""
        peer, session = _peer()
        peer.protocol = ETH_PROTOCOLS[version]
        peer.announce_transactions([TYPED])
        ((code, payload),) = session.messages
        assert code == MessageCode.NEW_POOLED_TRANSACTION_HASHES
        expected: List[Any] = [
            b"\x06",
            [Uint(len(TYPED))],
            [bytes(transaction_hash(TYPED))],
        ]
        if version >= 72:
            expected.append(bytes(16))
        assert payload == eth_rlp.encode(expected)

    @pytest.mark.parametrize("hand_over", SENDS.values(), ids=SENDS.keys())
    def test_only_what_was_offered_and_asked_for_is_served(
        self, hand_over: Callable[[GossipPeer, List[bytes]], None]
    ) -> None:
        """Of two offered transactions, the one asked for is returned."""
        peer, session = _peer()
        hand_over(peer, [TYPED, LEGACY])
        session.messages.clear()

        wanted = [transaction_hash(TYPED), transaction_hash(OTHER)]
        _handle(
            peer,
            session,
            MessageCode.GET_POOLED_TRANSACTIONS,
            encode_get_pooled_transactions(7, wanted),
        )
        ((code, payload),) = session.messages
        assert code == MessageCode.POOLED_TRANSACTIONS
        assert decode_pooled_transactions(payload) == (7, [TYPED])
        assert peer.snapshot().requested_by_client == wanted
        assert peer.statistics.transcript[-1] == (
            "pooled transactions for 2 hashes -> 1 held"
        )

    @pytest.mark.parametrize("hand_over", SENDS.values(), ids=SENDS.keys())
    def test_an_empty_transaction_is_refused_up_front(
        self, hand_over: Callable[[GossipPeer, List[bytes]], None]
    ) -> None:
        """Nothing is written or offered when one transaction is empty."""
        peer, session = _peer()
        with pytest.raises(ValueError, match="empty byte string"):
            hand_over(peer, [TYPED, b""])
        assert session.messages == []
        _handle(
            peer,
            session,
            MessageCode.GET_POOLED_TRANSACTIONS,
            encode_get_pooled_transactions(7, [transaction_hash(TYPED)]),
        )
        ((_, payload),) = session.messages
        assert decode_pooled_transactions(payload) == (7, [])


UNDECODABLE = {
    "transactions": (
        MessageCode.TRANSACTIONS,
        eth_rlp.encode([b""]),
        "malformed Transactions message",
    ),
    "announcement": (
        MessageCode.NEW_POOLED_TRANSACTION_HASHES,
        eth_rlp.encode([b"\x06", [Uint(1)], [b"\xaa" * 32], bytes(15)]),
        "malformed NewPooledTransactionHashes message",
    ),
    "get-pooled": (
        MessageCode.GET_POOLED_TRANSACTIONS,
        eth_rlp.encode([Uint(1), [b"\xaa" * 31]]),
        "malformed GetPooledTransactions message",
    ),
    "pooled": (
        MessageCode.POOLED_TRANSACTIONS,
        eth_rlp.encode([b"\x00", []]),
        "malformed PooledTransactions message",
    ),
}
"""One gossip message of each kind that its decoder refuses."""


NOT_SNAPPY = b"\x05\xff\xff\xff\xff\xff"
"""A payload that claims five bytes and holds no valid Snappy element."""


class _ScriptedSession(RecordingSession):
    """A session that reads out a script, then ends like a closed socket."""

    def __init__(
        self, script: Sequence[Tuple[int, bytes] | Exception] = ()
    ) -> None:
        """Queue `script` to be read; an exception in it is raised."""
        super().__init__()
        self.script = list(script)
        self.closed = False
        self.on_frame_begin: Callable[[], None] | None = None

    def read_message(self) -> Tuple[int, bytes]:
        """Return the next scripted message, telling that it began."""
        if not self.script:
            raise OSError("script finished")
        if self.on_frame_begin is not None:
            self.on_frame_begin()
        message = self.script.pop(0)
        if isinstance(message, Exception):
            raise message
        return message

    def close(self) -> None:
        """Record the close."""
        self.closed = True


class TestUndecodableGossip:
    """A gossip message that does not decode costs one record, no more."""

    @pytest.mark.parametrize(
        "code, payload, reason",
        UNDECODABLE.values(),
        ids=UNDECODABLE.keys(),
    )
    def test_it_is_recorded_and_the_session_kept(
        self,
        code: int,
        payload: bytes,
        reason: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The loop reads on, and the next message is still sighted."""
        peer, _ = _peer()
        session = _ScriptedSession(
            [
                (code, payload),
                (MessageCode.TRANSACTIONS, encode_transactions([TYPED])),
            ]
        )
        with caplog.at_level(logging.WARNING):
            _run(peer, session)
        assert session.script == []
        assert session.closed
        assert peer.sighting(transaction_hash(TYPED)) is not None
        assert peer.snapshot().undecodable == [
            UndecodableMessage(code=code, reason=reason)
        ]
        assert peer.statistics.transcript == [
            f"undecodable message {int(code)}: {reason}",
            "transactions: 1 in full",
            "session ended: read failed: OSError('script finished')",
        ]
        assert [
            (record.levelname, record.getMessage())
            for record in caplog.records
            if record.name.endswith("gossip")
        ] == [
            (
                "WARNING",
                f"Kept the session after undecodable message {int(code)}: "
                f"{reason}",
            )
        ]
        assert session.messages == []

    def test_other_messages_keep_the_mock_peer_policy(self) -> None:
        """A malformed block request still raises, ending the session."""
        peer, session = _peer()
        with pytest.raises(ProtocolError, match="GetBlockBodies"):
            _handle(peer, session, MessageCode.GET_BLOCK_BODIES, b"\xff")
        assert peer.snapshot().undecodable == []


class TestStillAMockPeer:
    """Everything that is not gossip is answered as `MockPeer` answers."""

    def test_ping_is_answered(self) -> None:
        """A Ping gets its Pong."""
        peer, session = _peer()
        _handle(peer, session, MessageCode.PING, b"\xc0")
        assert session.messages == [(MessageCode.PONG, b"\xc0")]

    def test_a_request_is_answered_and_counted(self) -> None:
        """GetReceipts is answered as held by none, and counted."""
        peer, session = _peer()
        _handle(
            peer,
            session,
            MessageCode.GET_RECEIPTS,
            eth_rlp.encode([Uint(7), [b"\xcc" * 32]]),
        )
        assert session.messages == [
            (MessageCode.RECEIPTS, eth_rlp.encode([Uint(7), []]))
        ]
        assert peer.statistics.receipt_requests == 1


UNDER_THE_LOCK: Dict[str, Callable[[GossipPeer, RecordingSession], Any]] = {
    "transactions": lambda peer, session: _handle(
        peer, session, MessageCode.TRANSACTIONS, encode_transactions([TYPED])
    ),
    "undecodable": lambda peer, session: _handle(
        peer, session, MessageCode.TRANSACTIONS, b"\xff"
    ),
    "client-request": lambda peer, session: _handle(
        peer,
        session,
        MessageCode.GET_POOLED_TRANSACTIONS,
        encode_get_pooled_transactions(7, [transaction_hash(TYPED)]),
    ),
    "unrequested-reply": lambda peer, session: _handle(
        peer,
        session,
        MessageCode.POOLED_TRANSACTIONS,
        encode_pooled_transactions(9, [TYPED]),
    ),
    "send": lambda peer, _: peer.send_transactions([TYPED]),
    "announce": lambda peer, _: peer.announce_transactions([TYPED]),
    "fetch": lambda peer, _: peer.fetch([transaction_hash(TYPED)], timeout=0),
    "snapshot": lambda peer, _: peer.snapshot(),
}
"""Everything that writes a record with its transcript line, or copies them."""


class _StoppingSession(_ScriptedSession):
    """A session whose owner asks it to stop just as its read fails."""

    def __init__(self, stop: threading.Event) -> None:
        """Set `stop` when read."""
        super().__init__()
        self.stop = stop

    def read_message(self) -> Tuple[int, bytes]:
        """Stop the loop, then fail as a socket closed under it does."""
        self.stop.set()
        return super().read_message()


class _IdleSession(RecordingSession):
    """A session with nothing to read until it is closed."""

    def __init__(self) -> None:
        """Start open."""
        super().__init__()
        self.closed = threading.Event()

    def read_message(self) -> Tuple[int, bytes]:
        """Time out while open; fail once closed."""
        if self.closed.wait(0.01):
            raise OSError("closed")
        raise TimeoutError

    def close(self) -> None:
        """Wake the reader."""
        self.closed.set()


def _run(
    peer: GossipPeer, session: Any, stop: threading.Event | None = None
) -> None:
    """Run the peer's message loop over `session` as the observed one."""
    _observe(peer, session)
    peer._run(
        cast(RLPxSession, session),
        stop or threading.Event(),
        threading.Event(),
    )


SESSION_ENDS = {
    "read-error": (
        [],
        "read failed: OSError('script finished')",
    ),
    "disconnect": (
        [(MessageCode.DISCONNECT, eth_rlp.encode([Uint(4)]))],
        "the client disconnected (reason 4)",
    ),
    "malformed-block-request": (
        [(MessageCode.GET_BLOCK_BODIES, b"\xff")],
        "message 21 failed: ProtocolError('malformed GetBlockBodies message')",
    ),
    "undecompressable-block-request": (
        [UndecompressableMessageError(MessageCode.GET_BLOCK_BODIES, "bad")],
        "read failed: invalid snappy payload in message 21: bad",
    ),
}
"""What ends a message loop, and the reason recorded for it."""


class TestSessionEnd:
    """A dead observer says so; it is never read as a silent client."""

    @pytest.mark.parametrize(
        "script, reason", SESSION_ENDS.values(), ids=SESSION_ENDS.keys()
    )
    def test_the_end_is_recorded_with_its_reason_and_time(
        self, script: List[Any], reason: str
    ) -> None:
        """The accessor, the snapshot and the transcript all carry it."""
        peer, _ = _peer()
        assert peer.session_end() is None
        assert peer.snapshot().session_end is None
        before = time.monotonic()
        _run(peer, _ScriptedSession(script))
        after = time.monotonic()
        end = peer.session_end()
        assert end is not None
        assert end.reason == reason
        assert before <= end.at <= after
        assert peer.snapshot().session_end is end
        assert peer.statistics.transcript[-1] == f"session ended: {reason}"

    def test_a_loop_this_peer_stopped_says_so(self) -> None:
        """A read that fails under a requested stop is not the reason."""
        peer, _ = _peer()
        stop = threading.Event()
        _run(peer, _StoppingSession(stop), stop)
        end = peer.session_end()
        assert end is not None and end.reason == "closed by this peer"

    def test_a_straggler_does_not_end_the_current_session(self) -> None:
        """Only the current session's loop speaks for the peer."""
        peer, _ = _peer()
        peer._run(
            cast(RLPxSession, _ScriptedSession()),
            threading.Event(),
            threading.Event(),
        )
        assert peer.session_end() is None
        assert peer.statistics.transcript == []

    def test_a_stopped_straggler_does_not_end_the_current_session(
        self,
    ) -> None:
        """Being told to stop does not make an old loop the current one."""
        peer, _ = _peer()
        stop = threading.Event()
        stop.set()
        peer._run(
            cast(RLPxSession, _ScriptedSession()), stop, threading.Event()
        )
        assert peer.observing
        assert peer.session_end() is None

    def test_a_new_session_has_not_ended(self) -> None:
        """Starting again clears the previous end; closing records one."""
        peer, _ = _peer()
        _run(peer, _ScriptedSession())
        assert peer.session_end() is not None
        peer._session = cast(RLPxSession, _IdleSession())
        peer.start()
        try:
            assert peer.session_end() is None
            assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None
        finally:
            peer.close()
        end = peer.session_end()
        assert end is not None and end.reason == "closed by this peer"

    def test_wait_for_on_a_dead_session_raises_at_once(self) -> None:
        """No timeout is waited out, and the end comes with the error."""
        peer, _ = _peer()
        _run(peer, _ScriptedSession())
        started = time.monotonic()
        with pytest.raises(ObserverDeadError, match="script finished") as dead:
            peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY
        assert dead.value.end is peer.session_end()

    def test_wait_for_is_woken_by_the_session_ending(self) -> None:
        """A session that dies during the wait ends it at once."""
        peer, _ = _peer()
        _later(0.05, _run, peer, _ScriptedSession())
        started = time.monotonic()
        with pytest.raises(ObserverDeadError):
            peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY

    def test_a_sighting_made_before_the_end_is_still_returned(self) -> None:
        """What was observed stays evidence after the session ends."""
        peer, _ = _peer()
        _run(
            peer,
            _ScriptedSession(
                [(MessageCode.TRANSACTIONS, encode_transactions([TYPED]))]
            ),
        )
        assert peer.session_end() is not None
        sighting = peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)
        assert sighting is not None
        assert sighting is peer.sighting(transaction_hash(TYPED))

    def test_fetch_on_a_dead_session_raises_and_sends_nothing(self) -> None:
        """No request goes to a session nobody reads."""
        peer, _ = _peer()
        session = _ScriptedSession()
        _run(peer, session)
        with pytest.raises(ObserverDeadError, match="script finished"):
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert session.messages == []
        assert peer._awaited == {}

    def test_fetch_is_woken_by_the_session_ending(self) -> None:
        """A session that dies before replying ends the fetch at once."""
        peer, session = _peer()
        _later(0.05, _run, peer, _ScriptedSession())
        started = time.monotonic()
        with pytest.raises(ObserverDeadError):
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY
        assert len(session.messages) == 1
        assert peer._awaited == {}

    def test_a_reply_in_hand_outlives_the_session(self) -> None:
        """A fetch answered before the session ended returns its reply."""
        peer, _ = _peer()

        class _LastWords(_ClientSession):
            """A client that answers, and is gone before the fetch looks."""

            def write_message(self, code: int, payload: bytes) -> None:
                """Answer the request, then end the session."""
                super().write_message(code, payload)
                with peer._gossip:
                    peer._end("gone")

        _observe(peer, _LastWords(peer, [TYPED]))
        assert peer.fetch([transaction_hash(TYPED)], timeout=1) == [TYPED]

    @pytest.mark.parametrize(
        "clone",
        [
            pytest.param(lambda e: pickle.loads(pickle.dumps(e)), id="pickle"),
            pytest.param(copy.copy, id="copy"),
        ],
    )
    def test_the_error_survives_a_copy(
        self, clone: Callable[[Exception], Exception]
    ) -> None:
        """pytest-xdist pickles an exception to report it."""
        error = ObserverDeadError(SessionEnd("gone", 12.5))
        cloned = clone(error)
        assert type(cloned) is ObserverDeadError
        assert cloned is not error
        assert cloned.end == SessionEnd("gone", 12.5)
        assert str(cloned) == "the gossip peer is not observing: gone"


class _HeldCondition(threading.Condition):
    """
    A condition whose waiter misses every wake-up until it is released.

    `wait` says that it waits, lets go of the lock and comes back only
    when released, so the test decides everything that happens while a
    caller is blocked.
    """

    def __init__(self, lock: threading.Lock) -> None:
        """Wait on `lock`."""
        super().__init__(lock)
        self.waiting = threading.Event()
        self.released = threading.Event()

    def wait(self, timeout: float | None = None) -> bool:
        """Sleep, with the lock let go, until released."""
        del timeout
        self.waiting.set()
        self.release()
        try:
            return self.released.wait(LONG_TIMEOUT)
        finally:
            self.acquire()


class _SpiedCondition(threading.Condition):
    """A condition that says when a caller has begun to wait on it."""

    def __init__(self, lock: threading.Lock) -> None:
        """Wait on `lock`."""
        super().__init__(lock)
        self.waiting = threading.Event()

    def wait(self, timeout: float | None = None) -> bool:
        """Say so, then wait as usual."""
        self.waiting.set()
        return super().wait(timeout)


class _StuckSession(_ScriptedSession):
    """
    A session whose client pings and does not read: the Pong blocks in
    its write. After the script nothing comes until it is closed.
    """

    def __init__(self) -> None:
        """Start with the Ping unread and no write under way."""
        super().__init__([(MessageCode.PING, b"\xc0")])
        self.entered = threading.Event()
        self.release = threading.Event()
        self.shut = threading.Event()

    def read_message(self) -> Tuple[int, bytes]:
        """Read the script, then time out until closed."""
        if self.script:
            return super().read_message()
        if self.shut.wait(0.01):
            raise OSError("closed")
        raise TimeoutError

    def write_message(self, code: int, payload: bytes) -> None:
        """Block a Pong until released; record everything."""
        if code == MessageCode.PONG:
            self.entered.set()
            assert self.release.wait(LONG_TIMEOUT)
        super().write_message(code, payload)

    def close(self) -> None:
        """Let go of the write and wake the reader."""
        super().close()
        self.release.set()
        self.shut.set()


def _loop(peer: GossipPeer, session: Any) -> threading.Thread:
    """
    Run the message loop of `session` on a thread of its own.

    Whether the peer observes `session` is the caller's business; close
    the session to end the loop.
    """
    loop = threading.Thread(
        target=peer._run,
        args=(
            cast(RLPxSession, session),
            threading.Event(),
            threading.Event(),
        ),
    )
    loop.start()
    return loop


def _dial_idle(peer: MockPeer, *_arguments: Any, **_keywords: Any) -> None:
    """Stand in for `MockPeer.connect`: install a session with no dial."""
    peer._session = cast(RLPxSession, _IdleSession())


def _reconnect(peer: GossipPeer) -> None:
    """Redial as an owner does."""
    peer.reconnect(cast(Any, None))


def _start_over(peer: GossipPeer) -> None:
    """Start a new session without closing the one that runs."""
    peer._session = cast(RLPxSession, _IdleSession())
    peer.start()


def _leave_running(peer: GossipPeer) -> None:
    """Do nothing to the session before the next one starts."""
    del peer


REDIALS = {
    "reconnect": (_reconnect, "closed by this peer"),
    "start-over": (_start_over, "replaced by a new session"),
}
"""How an owner replaces a session, and the end the old one is given."""

WAITS: Dict[str, Callable[[GossipPeer, float], Any]] = {
    "wait_for": lambda peer, timeout: peer.wait_for(
        transaction_hash(TYPED), timeout
    ),
    "fetch": lambda peer, timeout: peer.fetch(
        [transaction_hash(TYPED)], timeout
    ),
}
"""The two calls that wait on the client, each for `timeout` seconds."""


class TestObserving:
    """Only a connected, started, unended session is being observed."""

    def test_a_session_never_started_is_not_observed(self) -> None:
        """Connected with no loop: no wait may report silence."""
        peer = _unconnected()
        session = RecordingSession()
        peer._session = cast(RLPxSession, session)
        assert not peer.observing
        assert peer.session_end() is None
        wanted = transaction_hash(TYPED)
        started = time.monotonic()
        for wait in WAITS.values():
            with pytest.raises(ObserverDeadError, match="never started"):
                wait(peer, 0.5)
        with pytest.raises(ObserverDeadError) as dead:
            peer.wait_for(wanted, timeout=LONG_TIMEOUT)
        assert started <= dead.value.end.at <= time.monotonic()
        assert time.monotonic() - started < PROMPTLY
        assert session.messages == []
        assert peer._awaited == {} and peer._unanswered == {}

    def test_a_started_session_is_observed(self) -> None:
        """Starting the loop is what makes silence evidence."""
        peer = _unconnected()
        peer._session = cast(RLPxSession, _IdleSession())
        peer.start()
        try:
            assert peer.observing
            assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None
        finally:
            peer.close()
        assert not peer.observing

    def test_starting_needs_a_session(self) -> None:
        """A loop with nothing to read would observe nothing."""
        peer = _unconnected()
        with pytest.raises(AssertionError, match="not connected"):
            peer.start()
        assert not peer.observing

    @pytest.mark.parametrize("error", [RuntimeError, KeyboardInterrupt])
    def test_a_loop_that_could_not_start_is_an_end(
        self, monkeypatch: pytest.MonkeyPatch, error: type[BaseException]
    ) -> None:
        """
        No thread, no observer: the failure is raised and recorded,
        whatever it is. An interrupt leaves no loop behind either.
        """

        def fail(peer: MockPeer) -> None:
            del peer
            raise error("can't start new thread")

        monkeypatch.setattr(MockPeer, "start", fail)
        peer = _unconnected()
        peer._session = cast(RLPxSession, RecordingSession())
        with pytest.raises(error, match="new thread"):
            peer.start()
        assert not peer.observing
        with pytest.raises(ObserverDeadError, match="could not be started"):
            peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)

    def test_close_without_a_loop_records_the_end(self) -> None:
        """An owner's close ends a session no loop ever ran for."""
        peer = _unconnected()
        ends_at_close: List[Any] = []

        class _Closing(_ScriptedSession):
            """A session that notes what the peer says while it closes."""

            def close(self) -> None:
                """Until the close is done, nothing has ended."""
                ends_at_close.append(dict(peer._ends))
                super().close()

        session = _Closing()
        peer._session = cast(RLPxSession, session)
        before = time.monotonic()
        peer.close()
        assert session.closed
        assert ends_at_close == [{}]
        end = peer.session_end()
        assert end is not None and end.reason == "closed by this peer"
        assert before <= end.at <= time.monotonic()
        assert peer.snapshot().session_end is end
        assert peer.statistics.transcript == [
            "session ended: closed by this peer"
        ]
        for wait in WAITS.values():
            with pytest.raises(ObserverDeadError) as dead:
                wait(peer, 0.5)
            assert dead.value.end is end
        assert session.messages == []

    def test_close_records_the_end_under_the_lifecycle_lock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No dial can begin between the close and the end it records."""
        peer = _unconnected()
        peer._session = cast(RLPxSession, _ScriptedSession())
        taken_by_another: List[bool] = []
        record = peer._end

        def try_to_take() -> None:
            taken = peer._lifecycle.acquire(blocking=False)
            taken_by_another.append(taken)
            if taken:
                peer._lifecycle.release()

        def spied(reason: str) -> None:
            other = threading.Thread(target=try_to_take)
            other.start()
            other.join(timeout=LONG_TIMEOUT)
            record(reason)

        monkeypatch.setattr(peer, "_end", spied)
        peer.close()
        assert taken_by_another == [False]
        assert peer.session_end() is not None

    def test_close_keeps_the_end_a_loop_recorded(self) -> None:
        """Why the loop ended is not overwritten by the close after it."""
        peer, _ = _peer()
        _run(peer, _ScriptedSession())
        end = peer.session_end()
        peer.close()
        assert end is not None and peer.session_end() is end
        assert peer.statistics.transcript == [
            "session ended: read failed: OSError('script finished')"
        ]

    def test_a_redialed_session_is_not_observed_until_started(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`connect` begins a session that has no end and no loop yet."""
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer, _ = _peer()
        _observe(peer, _IdleSession())
        peer.close()
        assert peer.session_end() is not None
        peer.connect(cast(Any, None))
        assert peer.session_end() is None
        assert not peer.observing
        with pytest.raises(ObserverDeadError, match="never started"):
            peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)
        generation = peer._generation
        peer.start()
        try:
            # The session `connect` made is the one that was started.
            assert peer._generation == generation
            assert peer.observing
        finally:
            peer.close()

    def test_a_session_dialed_over_before_it_started_was_never_observed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only the session that was started is the observed one."""
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer = _unconnected()
        peer.connect(cast(Any, None))
        dialed_over = peer._generation
        peer.connect(cast(Any, None))
        peer._begin_observing()
        assert peer._generation != dialed_over
        with peer._gossip:
            assert peer._unobserved(peer._generation) is None
            end = peer._unobserved(dialed_over)
        assert end is not None and "never started" in end.reason

    def test_a_failed_request_ends_only_its_own_session(self) -> None:
        """A write that fails after a redial says nothing of the new one."""
        peer = _unconnected()

        class _RedialedMidWrite(RecordingSession):
            """A session replaced while its last write is under way."""

            def write_message(self, code: int, payload: bytes) -> None:
                """Fail, with the next session already started."""
                del code, payload
                peer._session = cast(RLPxSession, RecordingSession())
                peer._begin_observing()
                raise OSError(32, "Broken pipe")

        _observe(peer, _RedialedMidWrite())
        with pytest.raises(ObserverDeadError, match="replaced"):
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert peer.observing
        assert peer.session_end() is None

    def test_connecting_replaces_a_session_that_still_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A dial over an observed session ends it by name."""
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer, _ = _peer()
        peer.connect(cast(Any, None))
        assert not peer.observing
        assert peer.session_end() is None
        assert peer._ends[0].reason == "replaced by a new session"
        assert peer.statistics.transcript == [
            "session ended: replaced by a new session"
        ]

    @pytest.mark.parametrize(
        "redial, reason", REDIALS.values(), ids=REDIALS.keys()
    )
    @pytest.mark.parametrize("wait", WAITS.values(), ids=WAITS.keys())
    def test_a_wait_blocked_across_a_redial_raises(
        self,
        monkeypatch: pytest.MonkeyPatch,
        wait: Callable[[GossipPeer, float], Any],
        redial: Callable[[GossipPeer], None],
        reason: str,
    ) -> None:
        """
        The caller sleeps through the whole redial and wakes to a new,
        live session: the one it waited on is gone all the same. An
        unreadable reply in the new session is none of its business.
        """
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer = _unconnected()
        held = _HeldCondition(peer._lock)
        peer._gossip = held
        first = _IdleSession()
        peer._session = cast(RLPxSession, first)
        peer.start()
        outcome: List[Any] = []

        def call() -> None:
            try:
                outcome.append(wait(peer, 0.5))
            except Exception as error:
                outcome.append(error)

        waiter = threading.Thread(target=call)
        waiter.start()
        try:
            assert held.waiting.wait(LONG_TIMEOUT)
            redial(peer)
            assert peer.observing
            assert peer.session_end() is None
            peer._handle(
                peer._live_session(), MessageCode.POOLED_TRANSACTIONS, b"\xff"
            )
        finally:
            held.released.set()
            waiter.join(timeout=LONG_TIMEOUT)
            peer.close()
            first.close()
        (dead,) = outcome
        assert isinstance(dead, ObserverDeadError)
        assert dead.end.reason == reason
        assert peer._awaited == {}

    @pytest.mark.parametrize(
        "end",
        [
            pytest.param(GossipPeer.close, id="closed"),
            pytest.param(_leave_running, id="replaced"),
            pytest.param(
                lambda peer: _run(peer, _ScriptedSession()), id="loop-ended"
            ),
        ],
    )
    def test_a_reply_in_a_later_session_serves_no_earlier_request(
        self, end: Callable[[GossipPeer], None]
    ) -> None:
        """
        A request ends with its session. The client's reply to it in
        the next session was not asked for there: it is not served, and
        what it holds is recorded as unasked.
        """
        peer = _unconnected()
        _observe(peer, _ScriptedSession())
        wanted = transaction_hash(TYPED)
        assert peer.fetch([wanted], timeout=0.01) is None
        assert peer._unanswered == {1: frozenset([wanted])}
        end(peer)
        later = RecordingSession()
        peer._session = cast(RLPxSession, later)
        peer._begin_observing()
        assert peer._unanswered == {}
        _handle(
            peer,
            later,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [TYPED]),
        )
        assert not peer.was_served(wanted)
        records = peer.snapshot()
        assert records.served == {}
        assert records.unasked == {wanted: TYPED}
        assert peer.statistics.transcript[-1] == (
            "unrequested reply 1 (1 transactions) ignored"
        )

    def test_a_loop_that_outlived_its_session_asks_and_serves_nothing(
        self,
    ) -> None:
        """Only the observed session's requests and replies count."""
        peer, session = _peer()
        straggler = RecordingSession()
        _handle(
            peer,
            straggler,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        wanted = transaction_hash(TYPED)
        assert peer.sighting(wanted) is not None
        assert straggler.messages == [] and session.messages == []

        assert peer.fetch([wanted], timeout=0.01) is None
        reply = encode_pooled_transactions(1, [TYPED])
        _handle(peer, straggler, MessageCode.POOLED_TRANSACTIONS, reply)
        assert not peer.was_served(wanted)
        _handle(peer, session, MessageCode.POOLED_TRANSACTIONS, reply)
        assert peer.was_served(wanted)

    def test_a_dial_begins_the_session_before_it_dials(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """
        While the dial is under way, and after it failed, the session
        it replaces is no longer read as observed.
        """
        peer, _ = _peer()
        replaced = peer._generation
        during: List[Any] = []

        def refuse(
            dialing: MockPeer, *_arguments: Any, **_keywords: Any
        ) -> None:
            del dialing
            during.append((peer.observing, peer._generation))
            raise OSError("refused")

        monkeypatch.setattr(MockPeer, "connect", refuse)
        with pytest.raises(OSError, match="refused"):
            peer.connect(cast(Any, None))
        assert during == [(False, replaced + 1)]
        assert not peer.observing
        with pytest.raises(ObserverDeadError, match="never started"):
            peer.wait_for(transaction_hash(TYPED), timeout=LONG_TIMEOUT)

    @pytest.mark.parametrize(
        "call",
        [
            pytest.param(
                lambda peer: peer.connect(cast(Any, None)), id="connect"
            ),
            pytest.param(GossipPeer.start, id="start"),
            pytest.param(
                lambda peer: peer.reconnect(cast(Any, None)), id="reconnect"
            ),
            pytest.param(GossipPeer.close, id="close"),
        ],
    )
    @pytest.mark.parametrize(
        "running", ["connect", "start", "reconnect", "close"]
    )
    def test_lifecycle_calls_exclude_one_another(
        self,
        monkeypatch: pytest.MonkeyPatch,
        running: str,
        call: Callable[[GossipPeer], None],
    ) -> None:
        """
        While one of them runs, another thread's call to any of them
        waits: a `start` cannot pick up a session a dial is replacing.
        """
        peer = _unconnected()
        peer._session = cast(RLPxSession, _IdleSession())
        inside = threading.Event()
        proceed = threading.Event()
        calls: List[str] = []

        def run_slowly(*_arguments: Any, **_keywords: Any) -> None:
            calls.append("first begins")
            inside.set()
            assert proceed.wait(LONG_TIMEOUT)
            calls.append("first ends")

        monkeypatch.setattr(MockPeer, running, run_slowly)
        arguments = [] if running in ("start", "close") else [None]
        first = threading.Thread(target=getattr(peer, running), args=arguments)
        first.start()
        assert inside.wait(LONG_TIMEOUT)
        for name in ("connect", "start", "reconnect", "close"):
            monkeypatch.setattr(
                MockPeer, name, lambda *_a, **_k: calls.append("second")
            )
        attempting = threading.Event()

        def attempt() -> None:
            attempting.set()
            call(peer)

        second = threading.Thread(target=attempt)
        second.start()
        assert attempting.wait(LONG_TIMEOUT)
        # The first caller holds the lock, and the second waits for it.
        assert not peer._lifecycle.acquire(blocking=False)
        second.join(timeout=0.05)
        assert second.is_alive()
        proceed.set()
        first.join(timeout=LONG_TIMEOUT)
        second.join(timeout=LONG_TIMEOUT)
        assert calls == ["first begins", "first ends", "second"]

    def test_a_live_session_after_a_redial_has_no_end(self) -> None:
        """The end a snapshot carries is the current session's, or none."""
        peer = _unconnected()
        _observe(peer, _ScriptedSession())
        peer.close()
        ended = peer.snapshot().session_end
        assert ended is not None and ended is peer.session_end()
        peer._session = cast(RLPxSession, RecordingSession())
        peer._begin_observing()
        assert peer.observing
        assert peer.session_end() is None
        assert peer.snapshot().session_end is None

    @pytest.mark.parametrize(
        "redial, reason", REDIALS.values(), ids=REDIALS.keys()
    )
    @pytest.mark.parametrize("wait", WAITS.values(), ids=WAITS.keys())
    def test_a_redial_wakes_a_blocked_wait_at_once(
        self,
        monkeypatch: pytest.MonkeyPatch,
        wait: Callable[[GossipPeer, float], Any],
        redial: Callable[[GossipPeer], None],
        reason: str,
    ) -> None:
        """A caller whose session was replaced does not wait out its time."""
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer = _unconnected()
        spied = _SpiedCondition(peer._lock)
        peer._gossip = spied
        first = _IdleSession()
        peer._session = cast(RLPxSession, first)
        peer.start()
        outcome: List[Any] = []

        def call() -> None:
            try:
                outcome.append(wait(peer, LONG_TIMEOUT))
            except Exception as error:
                outcome.append(error)

        waiter = threading.Thread(target=call)
        waiter.start()
        try:
            assert spied.waiting.wait(LONG_TIMEOUT)
            with spied:
                # The waiter let go of the lock: it is inside its wait.
                pass
            redial(peer)
            waiter.join(timeout=PROMPTLY)
            assert not waiter.is_alive()
        finally:
            peer.close()
            first.close()
            waiter.join(timeout=LONG_TIMEOUT)
        (dead,) = outcome
        assert isinstance(dead, ObserverDeadError)
        assert dead.end.reason == reason

    def test_records_outlive_a_redial(self) -> None:
        """What was sighted and served stays readable in the next session."""
        peer, session = _peer_of_client(TYPED)
        wanted = transaction_hash(TYPED)
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        peer._session = cast(RLPxSession, RecordingSession())
        peer._begin_observing()
        assert peer.was_served(wanted)
        assert peer.wait_for(wanted, timeout=LONG_TIMEOUT) is not None


BLINDING = {
    "transactions": True,
    "announcement": True,
    "get-pooled": False,
    "pooled": False,
}
"""Whether each undecodable message may have named a transaction."""


class TestBlindness:
    """A session that lives but could not read is no witness of silence."""

    @pytest.mark.parametrize("kind", BLINDING.keys())
    def test_a_wait_after_an_undecodable_message(self, kind: str) -> None:
        """
        A message that may have named the transaction and was not
        decoded forbids "silent" for the rest of the session; one that
        could not have named it does not.
        """
        code, payload, reason = UNDECODABLE[kind]
        peer, session = _peer()
        assert peer.blind_count() == 0
        _handle(peer, session, code, payload)
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([OTHER]),
        )
        wanted = transaction_hash(TYPED)
        if BLINDING[kind]:
            with pytest.raises(
                ObserverBlindError, match="1 undecodable"
            ) as blind:
                peer.wait_for(wanted, timeout=0.01)
            assert blind.value.undecodable == (
                UndecodableMessage(code, reason, observed=True),
            )
        else:
            assert peer.wait_for(wanted, timeout=0.01) is None
        assert peer.blind_count() == int(BLINDING[kind])
        assert peer.snapshot().blind_count == int(BLINDING[kind])
        # What was sighted is evidence all the same.
        assert peer.wait_for(transaction_hash(OTHER), timeout=0.01) is not None

    def test_a_message_missed_during_a_wait_is_told(self) -> None:
        """The caller slept through it; its wait is refused all the same."""
        peer, session = _peer()
        held = _HeldCondition(peer._lock)
        peer._gossip = held
        outcome: List[Any] = []

        def call() -> None:
            try:
                outcome.append(
                    peer.wait_for(transaction_hash(TYPED), timeout=0.05)
                )
            except Exception as error:
                outcome.append(error)

        waiter = threading.Thread(target=call)
        waiter.start()
        try:
            assert held.waiting.wait(LONG_TIMEOUT)
            _handle(peer, session, *UNDECODABLE["announcement"][:2])
        finally:
            held.released.set()
            waiter.join(timeout=LONG_TIMEOUT)
        (blind,) = outcome
        assert isinstance(blind, ObserverBlindError)
        assert len(blind.undecodable) == 1

    def test_the_next_connection_sees_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Blindness ends with its connection; the count never goes back."""
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer, session = _peer()
        _handle(peer, session, *UNDECODABLE["transactions"][:2])
        peer.connect(cast(Any, None))
        peer.start()
        try:
            assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None
            assert peer.blind_count() == 1
        finally:
            peer.close()

    def test_starting_again_on_the_same_connection_stays_blind(self) -> None:
        """Only a new connection ends blindness, not a new loop."""
        peer = _unconnected()
        session = _IdleSession()
        peer._session = cast(RLPxSession, session)
        peer.start()
        try:
            _handle(peer, session, *UNDECODABLE["transactions"][:2])
            generation = peer._generation
            peer.start()
            assert peer._generation == generation + 1
            with pytest.raises(ObserverBlindError, match="1 undecodable"):
                peer.wait_for(transaction_hash(TYPED), timeout=0.01)
        finally:
            peer.close()

    def test_a_second_undecodable_message_does_not_reset_the_first(
        self,
    ) -> None:
        """Two missed messages in one session are two reasons, not none."""
        peer, session = _peer()
        for kind in ("transactions", "announcement"):
            _handle(peer, session, *UNDECODABLE[kind][:2])
        with pytest.raises(ObserverBlindError, match="2 undecodable") as blind:
            peer.wait_for(transaction_hash(TYPED), timeout=0.01)
        assert len(blind.value.undecodable) == 2
        assert peer.blind_count() == 2

    def test_the_error_carries_every_missed_message(self) -> None:
        """All of this session's, in order, and none of an earlier one's."""
        peer, session = _peer()
        _handle(peer, session, *UNDECODABLE["announcement"][:2])
        with peer._gossip:
            peer._blind_before = len(peer._blind)
        kinds = ("transactions", "announcement", "transactions")
        for kind in kinds:
            _handle(peer, session, *UNDECODABLE[kind][:2])
        with pytest.raises(ObserverBlindError, match="3 undecodable") as blind:
            peer.wait_for(transaction_hash(TYPED), timeout=0.01)
        assert blind.value.undecodable == tuple(
            UndecodableMessage(*UNDECODABLE[kind][::2]) for kind in kinds
        )

    @pytest.mark.parametrize("code", SIGHTING_CODES)
    def test_an_invalid_snappy_payload_blinds_as_malformed_rlp_does(
        self, code: int
    ) -> None:
        """What did not decompress may have named the transaction too."""
        peer = _unconnected()
        session = _ScriptedSession(
            [
                UndecompressableMessageError(code, "bad"),
                (MessageCode.PING, b"\xc0"),
            ]
        )
        _observe(peer, session)
        watch = _WatchedSession(peer, cast(RLPxSession, session))
        assert watch.read_message() == (MessageCode.PING, b"\xc0")
        with pytest.raises(ObserverBlindError, match="1 undecodable") as blind:
            peer.wait_for(transaction_hash(TYPED), timeout=0.01)
        assert [missed.code for missed in blind.value.undecodable] == [code]
        assert peer.blind_count() == 1

    def test_a_snapshot_counts_blind_messages_over_the_lifetime(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Not the current session's: a redial leaves the count alone."""
        monkeypatch.setattr(MockPeer, "connect", _dial_idle)
        peer, session = _peer()
        _handle(peer, session, *UNDECODABLE["transactions"][:2])
        assert peer.snapshot().blind_count == 1
        peer.connect(cast(Any, None))
        peer.start()
        try:
            assert peer.snapshot().blind_count == 1
            _handle(
                peer,
                cast(RecordingSession, peer._session),
                *UNDECODABLE["announcement"][:2],
            )
            assert peer.snapshot().blind_count == 2
            assert peer.blind_count() == 2
        finally:
            peer.close()

    def test_fetch_on_a_blind_session_answers(self) -> None:
        """A reply, or none in time, is evidence about the reply alone."""
        peer, session = _peer_of_client(TYPED)
        _handle(peer, session, *UNDECODABLE["transactions"][:2])
        assert peer.fetch([transaction_hash(TYPED)], timeout=0.01) == [TYPED]
        _observe(peer, RecordingSession())
        assert peer.fetch([transaction_hash(OTHER)], timeout=0.01) is None
        with pytest.raises(ObserverBlindError):
            peer.wait_for(transaction_hash(OTHER), timeout=0.01)

    def test_a_sighting_outlives_a_blind_session_that_died(self) -> None:
        """A recorded sighting is always returned."""
        peer, session = _peer()
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([OTHER]),
        )
        _handle(peer, session, *UNDECODABLE["transactions"][:2])
        recorded = peer.sighting(transaction_hash(OTHER))
        assert recorded is not None
        assert peer.wait_for(transaction_hash(OTHER), timeout=0.01) is recorded
        _run(peer, _ScriptedSession())
        assert peer.session_end() is not None
        assert peer.wait_for(transaction_hash(OTHER), timeout=0.01) is recorded

    def test_a_session_both_dead_and_blind_is_dead(self) -> None:
        """The order: a sighting, then dead, then blind."""
        peer, session = _peer()
        _handle(peer, session, *UNDECODABLE["transactions"][:2])
        _run(peer, _ScriptedSession())
        with pytest.raises(ObserverDeadError, match="script finished"):
            peer.wait_for(transaction_hash(TYPED), timeout=0.01)

    def test_undecodable_messages_are_told_before_a_stall(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The order goes on: what was missed, then a stalled loop."""
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 0.0)
        peer = _unconnected()
        session = _StuckSession()
        _observe(peer, session)
        loop = _loop(peer, session)
        try:
            assert session.entered.wait(LONG_TIMEOUT)
            _handle(peer, session, *UNDECODABLE["transactions"][:2])
            with pytest.raises(
                ObserverBlindError, match="1 undecodable"
            ) as blind:
                peer.wait_for(transaction_hash(TYPED), timeout=0.01)
            assert len(blind.value.undecodable) == 1
        finally:
            session.close()
            loop.join(timeout=LONG_TIMEOUT)

    def test_a_loop_that_outlived_its_session_blinds_and_ends_nothing(
        self,
    ) -> None:
        """
        What an old session's loop could not decode is recorded as
        such, and touches no request, fetch or wait of the observed
        session.
        """
        peer, session = _peer()
        straggler = RecordingSession()
        wanted = transaction_hash(TYPED)
        assert peer.fetch([wanted], timeout=0.01) is None
        peer._awaited[1] = None
        _handle(peer, straggler, *UNDECODABLE["transactions"][:2])
        # A malformed reply carrying the observed session's request id.
        _handle(
            peer,
            straggler,
            MessageCode.POOLED_TRANSACTIONS,
            eth_rlp.encode([Uint(1), [b""]]),
        )
        # One whose request identifier cannot be read at all.
        peer._record_undecodable(
            cast(RLPxSession, straggler),
            MessageCode.POOLED_TRANSACTIONS,
            "bad",
            None,
        )
        assert peer._awaited == {1: None}
        assert peer._unanswered == {1: frozenset([wanted])}
        assert peer.blind_count() == 0
        assert [seen.observed for seen in peer.snapshot().undecodable] == [
            False,
            False,
            False,
        ]
        assert peer.statistics.transcript[-1] == (
            "undecodable message 26: bad (from an old session)"
        )
        del peer._awaited[1]
        assert peer.wait_for(transaction_hash(OTHER), timeout=0.01) is None
        _handle(
            peer,
            session,
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(1, [TYPED]),
        )
        assert peer.was_served(wanted)

    def test_a_loop_stuck_in_one_answer_is_not_reading(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A wait that ends with the loop inside one write saw nothing."""
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 0.0)
        peer = _unconnected()
        session = _StuckSession()
        _observe(peer, session)
        loop = _loop(peer, session)
        try:
            assert session.entered.wait(LONG_TIMEOUT)
            # An old session's loop that reads, answers and comes back
            # to read meanwhile changes nothing.
            straggler = _StuckSession()
            straggler.release.set()
            old = _loop(peer, straggler)
            _until(lambda: straggler.messages, "the straggler's pong")
            straggler.close()
            old.join(timeout=LONG_TIMEOUT)
            for wait in WAITS.values():
                with pytest.raises(
                    ObserverBlindError,
                    match="reading or answering one message",
                ) as blind:
                    wait(peer, 0.01)
                assert blind.value.undecodable == ()
            session.release.set()
            _until(
                lambda: peer._answering_since is None, "the loop reads again"
            )
            for wait in WAITS.values():
                assert wait(peer, 0.01) is None
            assert peer.observing
        finally:
            session.close()
            loop.join(timeout=LONG_TIMEOUT)

    @pytest.mark.parametrize(
        "minimum, refused",
        [
            pytest.param(0.0, True, id="lasted"),
            pytest.param(LONG_TIMEOUT, False, id="too-young"),
        ],
    )
    @pytest.mark.parametrize("wait", WAITS.values(), ids=WAITS.keys())
    def test_a_stall_that_began_during_the_wait(
        self,
        monkeypatch: pytest.MonkeyPatch,
        wait: Callable[[GossipPeer, float], Any],
        minimum: float,
        refused: bool,
    ) -> None:
        """
        It is told if it lasted `STALL_MINIMUM` to the end of the wait;
        the documented limit is a younger one, which is not noticed.
        """
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", minimum)
        peer = _unconnected()
        held = _HeldCondition(peer._lock)
        peer._gossip = held
        session = _StuckSession()
        _observe(peer, session)
        outcome: List[Any] = []

        def call() -> None:
            try:
                outcome.append(wait(peer, 0.05))
            except ObserverBlindError as error:
                outcome.append(error)

        waiter = threading.Thread(target=call)
        waiter.start()
        assert held.waiting.wait(LONG_TIMEOUT)
        loop = _loop(peer, session)
        try:
            assert session.entered.wait(LONG_TIMEOUT)
            held.released.set()
            waiter.join(timeout=LONG_TIMEOUT)
        finally:
            held.released.set()
            session.close()
            loop.join(timeout=LONG_TIMEOUT)
        (result,) = outcome
        if refused:
            assert isinstance(result, ObserverBlindError)
            assert "reading or answering one message" in result.reason
        else:
            assert result is None

    def test_a_wait_of_no_length_reports_no_stall(self) -> None:
        """
        A healthy loop is inside a message now and then; only one that
        has been there for `STALL_MINIMUM` is stalled, however short
        the wait that finds it.
        """
        assert STALL_MINIMUM >= 0.1
        peer = _unconnected()
        session = _StuckSession()
        _observe(peer, session)
        loop = _loop(peer, session)
        try:
            assert session.entered.wait(LONG_TIMEOUT)
            for wait in WAITS.values():
                assert wait(peer, 0) is None
            with peer._gossip:
                assert peer._answering_since is not None
                peer._answering_since -= STALL_MINIMUM
            for wait in WAITS.values():
                with pytest.raises(ObserverBlindError, match="one message"):
                    wait(peer, 0)
        finally:
            session.close()
            loop.join(timeout=LONG_TIMEOUT)

    def test_a_stall_of_exactly_the_minimum_is_told(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The minimum is the least a stall lasts, itself included."""
        peer, _ = _peer()
        clock = SimpleNamespace(monotonic=lambda: 101.0)
        monkeypatch.setattr(gossip_module, "time", clock)
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 1.0)
        peer._answering_since = 100.0
        with pytest.raises(ObserverBlindError, match="1.00 s after"):
            peer.wait_for(transaction_hash(TYPED), timeout=0)
        peer._answering_since = 100.5
        assert peer.wait_for(transaction_hash(TYPED), timeout=0) is None

    def test_a_stuck_loop_of_an_old_session_deafens_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only the observed session's loop reads for the peer."""
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 0.0)
        peer, _ = _peer()
        straggler = _StuckSession()
        loop = _loop(peer, straggler)
        try:
            assert straggler.entered.wait(LONG_TIMEOUT)
            assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None
        finally:
            straggler.close()
            loop.join(timeout=LONG_TIMEOUT)

    def test_a_session_that_ends_mid_answer_leaves_no_stuck_loop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The next session is not deaf for its predecessor's last write."""
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 0.0)
        peer = _unconnected()
        session = _StuckSession()
        _observe(peer, session)
        loop = _loop(peer, session)
        try:
            assert session.entered.wait(LONG_TIMEOUT)
            peer._session = cast(RLPxSession, RecordingSession())
            peer._begin_observing()
            assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None
        finally:
            session.close()
            loop.join(timeout=LONG_TIMEOUT)
        assert peer.wait_for(transaction_hash(TYPED), timeout=0.01) is None

    @pytest.mark.parametrize(
        "clone",
        [
            pytest.param(lambda e: pickle.loads(pickle.dumps(e)), id="pickle"),
            pytest.param(copy.copy, id="copy"),
        ],
    )
    def test_the_error_survives_a_copy(
        self, clone: Callable[[Exception], Exception]
    ) -> None:
        """pytest-xdist pickles an exception to report it."""
        missed = (UndecodableMessage(18, "bad"),)
        error = ObserverBlindError("it missed one", missed)
        cloned = clone(error)
        assert type(cloned) is ObserverBlindError
        assert cloned is not error
        assert (cloned.reason, cloned.undecodable) == ("it missed one", missed)
        assert str(cloned) == "the gossip peer could not see: it missed one"


class TestUndecompressableGossip:
    """A gossip message with an invalid Snappy payload is read past."""

    def test_it_is_recorded_and_the_next_message_read(self) -> None:
        """The loop goes on to the message after it."""
        peer, _ = _peer()
        _run(
            peer,
            _ScriptedSession(
                [
                    UndecompressableMessageError(
                        MessageCode.TRANSACTIONS, "bad"
                    ),
                    (MessageCode.TRANSACTIONS, encode_transactions([TYPED])),
                ]
            ),
        )
        assert peer.sighting(transaction_hash(TYPED)) is not None
        assert peer.snapshot().undecodable == [
            UndecodableMessage(
                code=MessageCode.TRANSACTIONS,
                reason="invalid snappy payload in message 18: bad",
            )
        ]

    def test_an_undecompressable_reply_ends_every_fetch(self) -> None:
        """Its request identifier is unreadable, so it may answer any."""
        peer, _ = _peer()
        reply = UndecompressableMessageError(
            MessageCode.POOLED_TRANSACTIONS, "bad"
        )
        _later(0.05, _run, peer, _ScriptedSession([reply]))
        started = time.monotonic()
        with pytest.raises(ProtocolError, match="reply to request 1"):
            peer.fetch([transaction_hash(TYPED)], timeout=LONG_TIMEOUT)
        assert time.monotonic() - started < PROMPTLY

    def test_over_a_real_session_the_stream_stays_in_step(self) -> None:
        """
        After a frame whose payload does not decompress, the next frame
        still authenticates and decodes; a block request in that state
        ends the session, as it does for `MockPeer`.
        """
        left, right = socket.socketpair()
        secrets = (b"\x02" * 32, b"\x03" * 32)
        client = RLPxSession(
            left, *secrets, egress_seed=b"\x04" * 32, ingress_seed=b"\x05" * 32
        )
        ours = RLPxSession(
            right,
            *secrets,
            egress_seed=b"\x05" * 32,
            ingress_seed=b"\x04" * 32,
        )
        ours.set_timeout(0.05)
        ours.enable_snappy()
        peer, _ = _peer()
        loop = threading.Thread(target=_run, args=(peer, ours))
        loop.start()
        try:
            # Written uncompressed, to a session that expects Snappy.
            client.write_message(MessageCode.TRANSACTIONS, NOT_SNAPPY)
            client.enable_snappy()
            client.write_message(
                MessageCode.TRANSACTIONS, encode_transactions([TYPED])
            )
            wanted = transaction_hash(TYPED)
            assert peer.wait_for(wanted, timeout=LONG_TIMEOUT) is not None
            (undecodable,) = peer.snapshot().undecodable
            assert undecodable.code == MessageCode.TRANSACTIONS
            assert undecodable.reason.startswith(
                "invalid snappy payload in message 18"
            )
            assert peer.session_end() is None

            client._snappy = False
            client.write_message(MessageCode.GET_BLOCK_BODIES, NOT_SNAPPY)
            loop.join(timeout=LONG_TIMEOUT)
            end = peer.session_end()
            assert end is not None
            assert end.reason.startswith(
                "read failed: invalid snappy payload in message 21"
            )
        finally:
            client.close()
            ours.close()
            loop.join(timeout=LONG_TIMEOUT)


@pytest.fixture
def wire() -> Iterator[Tuple[GossipPeer, RLPxSession]]:
    """
    Yield a peer and the client's end of a real session it observes,
    read by the peer's real message loop.
    """
    left, right = socket.socketpair()
    secrets = (b"\x02" * 32, b"\x03" * 32)
    client = RLPxSession(
        left, *secrets, egress_seed=b"\x04" * 32, ingress_seed=b"\x05" * 32
    )
    ours = RLPxSession(
        right, *secrets, egress_seed=b"\x05" * 32, ingress_seed=b"\x04" * 32
    )
    for session in (client, ours):
        session.enable_snappy()
    ours.set_timeout(0.02)
    peer = _unconnected()
    _observe(peer, ours)
    stop = threading.Event()
    loop = threading.Thread(
        target=peer._run, args=(ours, stop, threading.Event())
    )
    loop.start()
    try:
        yield peer, client
    finally:
        stop.set()
        client.close()
        ours.close()
        loop.join(timeout=LONG_TIMEOUT)
        assert not loop.is_alive()


def _frame_of(session: RLPxSession, code: int, payload: bytes) -> bytes:
    """Return the next frame of `session` without sending it."""
    kept: List[bytes] = []

    class _Kept:
        """Stands in for the socket."""

        def sendall(self, data: bytes) -> None:
            """Keep the frame."""
            kept.append(data)

    connection = session._connection
    session._connection = cast(socket.socket, _Kept())
    try:
        session.write_message(code, payload)
    finally:
        session._connection = connection
    (frame,) = kept
    return frame


OVER_THE_WIRE: Dict[str, Tuple[int, bytes, bool]] = {
    "malformed-transactions": (*UNDECODABLE["transactions"][:2], True),
    "malformed-announcement": (*UNDECODABLE["announcement"][:2], True),
    "unsnappy-transactions": (MessageCode.TRANSACTIONS, NOT_SNAPPY, False),
    "unsnappy-announcement": (
        MessageCode.NEW_POOLED_TRANSACTION_HASHES,
        NOT_SNAPPY,
        False,
    ),
}
"""Messages that blind a session, and whether each is sent compressed."""


class TestOverARealSession:
    """Blindness and stalls as the real loop meets them on a socket."""

    @pytest.mark.parametrize("wait", WAITS.values(), ids=WAITS.keys())
    def test_a_frame_that_stalls_midway_is_not_silence(
        self,
        monkeypatch: pytest.MonkeyPatch,
        wire: Tuple[GossipPeer, RLPxSession],
        wait: Callable[[GossipPeer, float], Any],
    ) -> None:
        """
        Waiting for a message to begin is silence; a frame that began
        and has not finished is not, until the rest of it arrives.
        """
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 0.0)
        peer, client = wire
        assert wait(peer, 0.1) is None
        frame = _frame_of(
            client,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        # The header, its MAC and the start of the body.
        client._connection.sendall(frame[:40])
        _until(lambda: peer._answering_since is not None, "the frame began")
        with pytest.raises(
            ObserverBlindError, match="reading or answering one message"
        ):
            wait(peer, 0.05)
        assert peer.observing
        assert peer.blind_count() == 0
        client._connection.sendall(frame[40:])
        wanted = transaction_hash(TYPED)
        assert peer.wait_for(wanted, timeout=LONG_TIMEOUT) is not None
        _until(lambda: peer._answering_since is None, "the loop reads again")
        assert peer.wait_for(transaction_hash(OTHER), timeout=0.1) is None

    @pytest.mark.parametrize(
        "code, payload, compressed",
        OVER_THE_WIRE.values(),
        ids=OVER_THE_WIRE.keys(),
    )
    def test_a_message_the_loop_could_not_decode_blinds(
        self,
        wire: Tuple[GossipPeer, RLPxSession],
        code: int,
        payload: bytes,
        compressed: bool,
    ) -> None:
        """The session lives on, sees what follows, and is no witness."""
        peer, client = wire
        client._snappy = compressed
        client.write_message(code, payload)
        client._snappy = True
        client.write_message(
            MessageCode.TRANSACTIONS, encode_transactions([OTHER])
        )
        sent = transaction_hash(OTHER)
        assert peer.wait_for(sent, timeout=LONG_TIMEOUT) is not None
        with pytest.raises(ObserverBlindError, match="1 undecodable") as blind:
            peer.wait_for(transaction_hash(TYPED), timeout=0.05)
        assert [missed.code for missed in blind.value.undecodable] == [code]
        assert peer.blind_count() == 1
        assert peer.observing

    def test_a_stuck_write_of_an_automatic_fetch_is_a_stall(
        self,
        monkeypatch: pytest.MonkeyPatch,
        wire: Tuple[GossipPeer, RLPxSession],
    ) -> None:
        """
        The client announces more than a socket buffers and reads
        nothing, so the request for it cannot be written.
        """
        monkeypatch.setattr(gossip_module, "STALL_MINIMUM", 0.0)
        peer, client = wire
        many = [
            transaction_hash(index.to_bytes(4, "big"))
            for index in range(20_000)
        ]
        announcement = eth_rlp.encode(
            [bytes(len(many)), [Uint(100)] * len(many), list(many)]
        )
        client.write_message(
            MessageCode.NEW_POOLED_TRANSACTION_HASHES, announcement
        )
        assert peer.wait_for(many[-1], timeout=LONG_TIMEOUT) is not None
        # Not `fetch`: its own request would wait behind the stuck one.
        with pytest.raises(
            ObserverBlindError, match="reading or answering one message"
        ):
            peer.wait_for(transaction_hash(TYPED), timeout=0.2)
        assert peer.observing


NOT_A_HASH: Dict[str, Tuple[Any, type]] = {
    "hex-string": ("0x" + "aa" * 32, TypeError),
    "bytearray": (bytearray(32), TypeError),
    "integer": (7, TypeError),
    "none": (None, TypeError),
    "31-bytes": (bytes(31), ValueError),
    "33-bytes": (bytes(33), ValueError),
}
"""What is not a transaction hash, and the error it is refused with."""

HASH_TAKERS: Dict[str, Callable[[GossipPeer, Any], Any]] = {
    "wait_for": lambda peer, wanted: peer.wait_for(wanted, 0.01),
    "fetch": lambda peer, wanted: peer.fetch([wanted], 0.01),
    "sighting": lambda peer, wanted: peer.sighting(wanted),
    "was_served": lambda peer, wanted: peer.was_served(wanted),
}
"""Every public method that takes a hash."""


class TestHashArguments:
    """A hash is a `Hash` or 32 bytes; nothing else is quietly unmatched."""

    @pytest.mark.parametrize(
        "value, error", NOT_A_HASH.values(), ids=NOT_A_HASH.keys()
    )
    @pytest.mark.parametrize(
        "take", HASH_TAKERS.values(), ids=HASH_TAKERS.keys()
    )
    def test_anything_else_is_refused_before_anything_is_done(
        self,
        take: Callable[[GossipPeer, Any], Any],
        value: Any,
        error: type,
    ) -> None:
        """Refused by type or length, with nothing sent or recorded."""
        peer, session = _peer()
        with pytest.raises(error, match="a transaction hash is"):
            take(peer, value)
        assert session.messages == []
        assert peer._unanswered == {} and peer._awaited == {}
        assert peer.statistics.transcript == []

    def test_one_bad_hash_refuses_the_whole_fetch(self) -> None:
        """Nothing is asked for when any of the hashes is not one."""
        peer, session = _peer()
        with pytest.raises(TypeError):
            peer.fetch([transaction_hash(TYPED), "0x" + "aa" * 32], 0.01)  # type: ignore[list-item]
        with pytest.raises(TypeError):
            peer.fetch("0x" + "aa" * 32, 0.01)  # type: ignore[arg-type]
        assert session.messages == []
        assert peer._unanswered == {}

    @pytest.mark.parametrize("form", [Hash, bytes], ids=["Hash", "bytes"])
    def test_a_hash_or_its_bytes_name_the_same_transaction(
        self, form: Callable[[bytes], bytes]
    ) -> None:
        """Both forms find what was recorded under the hash."""
        peer, session = _peer_of_client(TYPED)
        _handle(
            peer,
            session,
            MessageCode.TRANSACTIONS,
            encode_transactions([TYPED]),
        )
        wanted = form(bytes(transaction_hash(TYPED)))
        assert type(wanted) is form
        recorded = peer.sighting(wanted)
        assert recorded is not None
        assert peer.wait_for(wanted, timeout=0.01) is recorded
        assert not peer.was_served(wanted)
        assert peer.fetch([wanted], timeout=0.01) == [TYPED]
        assert peer.was_served(wanted)
        ((_, request),) = session.messages
        assert decode_get_pooled_transactions(request) == (
            1,
            [transaction_hash(TYPED)],
        )


class TestRecordsAcrossThreads:
    """The message thread writes the records a test thread reads."""

    def test_a_snapshot_is_a_copy(self) -> None:
        """Changing a snapshot changes nothing the peer holds."""
        peer, session = _peer_of_client(TYPED)
        hashes = [transaction_hash(TYPED)]
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(TYPED),
        )
        _handle(
            peer,
            session,
            MessageCode.GET_POOLED_TRANSACTIONS,
            encode_get_pooled_transactions(3, hashes),
        )
        _handle(peer, session, MessageCode.TRANSACTIONS, b"\xff")
        # Asked for LEGACY, this client returns another transaction.
        session.held[transaction_hash(LEGACY)] = OTHER
        _handle(
            peer,
            session,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES,
            _announcement(LEGACY),
        )
        unasked = {transaction_hash(OTHER): OTHER}
        hashes.append(transaction_hash(LEGACY))
        taken = peer.snapshot()
        assert list(taken.sightings) == hashes
        assert taken.served == {hashes[0]: TYPED}
        assert taken.unasked == unasked
        assert taken.requested_by_client == hashes[:1]
        assert len(taken.undecodable) == 1

        taken.sightings.clear()
        taken.served.clear()
        taken.unasked.clear()
        taken.requested_by_client.clear()
        taken.undecodable.clear()
        again = peer.snapshot()
        assert list(again.sightings) == hashes
        assert again.served == {hashes[0]: TYPED}
        assert again.unasked == unasked
        assert again.requested_by_client == hashes[:1]
        assert len(again.undecodable) == 1

    @pytest.mark.parametrize(
        "act", UNDER_THE_LOCK.values(), ids=UNDER_THE_LOCK.keys()
    )
    def test_records_change_and_are_copied_under_the_peer_lock(
        self, act: Callable[[GossipPeer, RecordingSession], Any]
    ) -> None:
        """
        While another thread holds the lock no record changes and no
        snapshot is taken, so a snapshot never sees half of a message.
        """
        peer, session = _peer()
        actor = threading.Thread(target=act, args=(peer, session))
        with peer._lock:
            actor.start()
            actor.join(timeout=0.05)
            assert actor.is_alive()
            assert peer.statistics.transcript == []
            assert peer._sightings == {}
            assert peer._undecodable == []
            assert peer._requested_by_client == []
            assert peer._unanswered == {}
        actor.join(timeout=LONG_TIMEOUT)
        assert not actor.is_alive()

    def test_a_reader_loops_over_snapshots_while_the_handler_writes(
        self,
    ) -> None:
        """Looping over a snapshot never meets a record changing size."""
        peer, session = _peer(fetch_announced=False)
        stop = threading.Event()

        def write() -> None:
            number = 0
            while not stop.is_set():
                number += 1
                transaction = b"\x02" + eth_rlp.encode([Uint(number)])
                _handle(
                    peer,
                    session,
                    MessageCode.TRANSACTIONS,
                    encode_transactions([transaction]),
                )

        writer = threading.Thread(target=write)
        switch_interval = sys.getswitchinterval()
        # Switch threads often, so a read is interrupted mid-loop.
        sys.setswitchinterval(1e-5)
        writer.start()
        try:
            seen: List[Hash] = []
            deadline = time.monotonic() + 0.2
            while time.monotonic() < deadline:
                seen = [
                    sighted
                    for sighted, sighting in peer.snapshot().sightings.items()
                    if not sighting.announced
                ]
        finally:
            stop.set()
            writer.join()
            sys.setswitchinterval(switch_interval)
        assert seen
