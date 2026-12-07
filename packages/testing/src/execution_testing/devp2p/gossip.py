"""
A mock peer that takes part in transaction gossip.

`MockPeer` serves blocks and ignores every transaction message. This
peer also records what the client announces and sends, fetches announced
transactions, and can hand transactions to the client as a peer would.

It is an observer first. A gossip message it cannot decode is recorded
and the session is kept. It observes only while a session is connected
and its message loop runs; before that, after it, and across a redial
every wait raises `ObserverDeadError`: a dead observer is no evidence of
anything, and must never be read as "the client stayed silent". Nor is a
session that lived but could not read what the client sent: a wait that
saw nothing on one raises `ObserverBlindError`.

Which error a wait raises when more than one applies: a recorded
sighting is always returned; then a session that is not observed raises
`ObserverDeadError`; then undecodable messages, then a stalled message
loop, raise `ObserverBlindError`.
"""

import logging
import threading
import time
from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Optional,
    Sequence,
    Tuple,
)

from execution_testing.base_types import Hash

from .chain import Chain
from .keccak import keccak256
from .peer import HANDSHAKE_TIMEOUT, MockPeer
from .protocol import (
    GENESIS_FORK_ONLY,
    EthVersion,
    ForkSchedule,
    MessageCode,
    ProtocolError,
    TransactionAnnouncement,
    decode_get_pooled_transactions,
    decode_new_pooled_transaction_hashes,
    decode_pooled_transactions,
    decode_transactions,
    encode_get_pooled_transactions,
    encode_pooled_transactions,
    encode_transactions,
    is_legacy_transaction,
    peek_request_id,
)
from .rlpx import RLPxSession, UndecompressableMessageError

logger = logging.getLogger(__name__)


def transaction_hash(transaction: bytes) -> Hash:
    """
    Return the hash of a transaction that is the hash of its bytes.

    That is every transaction up to Amsterdam in its canonical bytes.
    A transaction carried with a network wrapper (blobs and proofs),
    and one of a type whose hash a fork defines otherwise, has another
    hash: a `GossipPeer` is given the function to use.
    """
    return Hash(keccak256(transaction))


def transaction_type(transaction: bytes) -> int:
    """Return the type of a transaction; a legacy one is type 0."""
    if not transaction:
        raise ValueError("an empty byte string is not a transaction")
    return 0 if is_legacy_transaction(transaction) else transaction[0]


@dataclass(frozen=True)
class Sighting:
    """The first time the client told this peer about a transaction."""

    announced: bool
    """Whether it came as a hash announcement; otherwise in full."""
    at: float
    """`time.monotonic()` when the message was handled."""


@dataclass(frozen=True)
class UndecodableMessage:
    """A gossip message from the client that could not be decoded."""

    code: int
    """The message code, as read from the wire."""
    reason: str
    """What the decoder refused."""
    observed: bool = True
    """
    Whether it came on the observed session; one read by a loop that
    outlived its session did not.
    """


@dataclass(frozen=True)
class SessionEnd:
    """Why and since when a session is not observed."""

    reason: str
    at: float
    """`time.monotonic()` when observing stopped."""


SIGHTING_CODES = (
    MessageCode.TRANSACTIONS,
    MessageCode.NEW_POOLED_TRANSACTION_HASHES,
)
"""The messages that tell this peer of a transaction."""

STALL_MINIMUM = 0.2
"""
Seconds the message loop must have been inside one message, reading its
frame or answering it, before a wait calls it stalled.

Below it a message in transit looks like any other late one, so a wait
of no length taken while a healthy loop writes a pong is not refused.
"""

NEVER_STARTED = "the message loop was never started"
CLOSED = "closed by this peer"
REPLACED = "replaced by a new session"


class ObserverDeadError(Exception):
    """
    Raised by a wait on a session that is not being observed.

    The session was never started, or it ended (its loop ended, its
    owner closed it, or a new session replaced it). Whatever the client
    did after `end.at` went unobserved, so the wait is no evidence that
    the client stayed silent.
    """

    def __init__(self, end: SessionEnd) -> None:
        """Carry why and since when the session is not observed."""
        super().__init__(f"the gossip peer is not observing: {end.reason}")
        self.end = end

    def __reduce__(self) -> Tuple[Any, ...]:
        """Rebuild from `end`, so pickle and copy work."""
        return type(self), (self.end,)


class ObserverBlindError(Exception):
    """
    Raised by a wait that saw nothing on a session that could not see.

    The session lives, but a message that may have named the awaited
    transaction could not be decoded (`undecodable` holds every one of
    this session), or the message loop was stalled inside one message
    when the wait ended (see `STALL_MINIMUM`) and read nothing else.
    Either way the wait is no evidence that the client stayed silent.
    """

    def __init__(
        self, reason: str, undecodable: Tuple[UndecodableMessage, ...] = ()
    ) -> None:
        """Carry why the session could not see, and what it missed."""
        super().__init__(f"the gossip peer could not see: {reason}")
        self.reason = reason
        self.undecodable = undecodable

    def __reduce__(self) -> Tuple[Any, ...]:
        """Rebuild from both fields, so pickle and copy work."""
        return type(self), (self.reason, self.undecodable)


@dataclass(frozen=True)
class GossipRecords:
    """
    A copy of everything a `GossipPeer` recorded up to one moment.

    The copy belongs to the caller: looping over it is safe while the
    peer goes on handling messages.
    """

    sightings: Dict[Hash, Sighting]
    """Every transaction the client announced or sent, by hash."""
    served: Dict[Hash, bytes]
    """Transactions this peer requested and the client returned."""
    unasked: Dict[Hash, bytes]
    """Transactions the client put in a reply that did not ask for them."""
    requested_by_client: List[Hash]
    """Hashes the client asked this peer for, in order."""
    undecodable: List[UndecodableMessage]
    """Gossip messages that could not be decoded, in order."""
    session_end: Optional[SessionEnd]
    """The end of the current session; `None` if it runs or never started."""
    blind_count: int
    """
    What `GossipPeer.blind_count` returned: the count over the peer's
    lifetime, not that of the current session.
    """


class _WatchedSession:
    """
    Stands in for a session in `MockPeer._run`, to see why the loop ends.

    It also reads past a gossip message whose Snappy payload is invalid,
    which the peer records as undecodable, and tells the peer while its
    loop is inside one message.
    """

    def __init__(self, peer: "GossipPeer", session: RLPxSession) -> None:
        """Watch `session` on behalf of `peer`."""
        self.peer = peer
        self.session = session
        self.ended_by = CLOSED
        session.on_frame_begin = self._frame_began

    def _frame_began(self) -> None:
        """Tell the peer its loop is inside a message from now on."""
        self.peer._mark_busy(self.session, True)

    def read_message(self) -> Tuple[int, bytes]:
        """
        Read one message, keeping the error that ends the loop.

        A loop that comes back to read has left the message before.
        """
        while True:
            self.peer._mark_busy(self.session, False)
            try:
                return self.session.read_message()
            except TimeoutError:
                raise
            except UndecompressableMessageError as error:
                if error.code not in self.peer._gossip_handlers:
                    self.ended_by = f"read failed: {error}"
                    raise
                self.peer._record_undecodable(
                    self.session, error.code, str(error), None
                )
            except Exception as error:
                self.ended_by = f"read failed: {error!r}"
                raise

    def close(self) -> None:
        """Close the watched session."""
        self.session.close()


class GossipPeer(MockPeer):
    """
    A `MockPeer` that records and exchanges pooled transactions.

    The records live as long as the peer: a redial, `set_chain` and
    `reset_statistics` all leave them alone. The message thread writes
    them, so read them through `sighting`, `was_served`, `wait_for`,
    `session_end` and `snapshot`, never through the private containers.

    The peer observes only while `observing` is true: a session is
    connected, its message loop was started and it has not ended. Each
    session is a generation of its own, so `wait_for` and `fetch` raise
    `ObserverDeadError` unless the session they started in is observed
    from their first moment to their last, even when a redial has a new
    session running by then. A caller must treat that time as
    unobserved, never as silence from the client.

    A live session can still be blind. Once it could not decode a
    Transactions or NewPooledTransactionHashes message, `wait_for`
    raises `ObserverBlindError` for every hash it has not sighted,
    until the next connection: any of them may have been in that
    message. Only `connect` and `reconnect` end blindness; `start` on
    the same connection does not. `fetch` still answers on a blind
    session: a reply that cannot be decoded ends its `fetch` by itself.
    `blind_count` counts those messages over the peer's lifetime, for a
    caller that compares it across a window of its own.

    A wait with no result also raises `ObserverBlindError` if, when it
    ends, the message loop has been inside one message for
    `STALL_MINIMUM` seconds or more: a frame that began to arrive and
    has not finished, or an answer still being written (to a client
    that does not read, say). Waiting for a message to begin is not a
    stall. The limits: a stall younger than `STALL_MINIMUM` when the
    wait ends is not noticed, and neither is one that ended before the
    wait did.

    A hash is given as a `Hash` or as 32 `bytes`; anything else raises
    `TypeError`, and bytes of another length `ValueError`, before the
    call does anything.

    `connect`, `start`, `reconnect` and `close` exclude one another, so
    the session a loop runs on is the one recorded as observed. One of
    them called from another thread waits for a dial under way.
    """

    def __init__(
        self,
        host: str,
        port: int,
        remote_public_key: bytes,
        private_key: bytes,
        network_id: int,
        eth_versions: Sequence[EthVersion] | None = None,
        serve_bals: bool = False,
        fork_schedule: ForkSchedule = GENESIS_FORK_ONLY,
        fetch_announced: bool = True,
        transaction_hash: Callable[[bytes], Hash] = transaction_hash,
    ) -> None:
        """
        Set up the records; the other arguments are `MockPeer`'s.

        With `fetch_announced` the peer requests every transaction the
        client announces, which shows whether the client serves it.
        `transaction_hash` names a transaction by its bytes as the
        client does: the hash of the bytes unless a fork says otherwise.
        """
        super().__init__(
            host,
            port,
            remote_public_key,
            private_key,
            network_id,
            eth_versions=eth_versions,
            serve_bals=serve_bals,
            fork_schedule=fork_schedule,
        )
        self.fetch_announced = fetch_announced
        self.transaction_hash = transaction_hash
        # Built on the peer's one lock, which also guards the transcript.
        # It is taken wherever two records must change together or a
        # waiter is woken; a single read or insert of one container is
        # atomic and does without.
        self._gossip = threading.Condition(self._lock)
        self._sightings: Dict[Hash, Sighting] = {}
        self._served: Dict[Hash, bytes] = {}
        self._unasked: Dict[Hash, bytes] = {}
        self._requested_by_client: List[Hash] = []
        self._undecodable: List[UndecodableMessage] = []
        self._generation = 0
        """Counts the sessions begun; guarded by the lock."""
        self._observed: Optional[RLPxSession] = None
        """The session whose loop runs for this generation, while it does."""
        self._ends: Dict[int, SessionEnd] = {}
        """The end of each generation that was observed or closed."""
        self._lifecycle = threading.RLock()
        """Held by `connect`, `start`, `reconnect` and `close`."""
        self._blind: List[UndecodableMessage] = []
        """Undecodable messages that may have named a transaction."""
        self._blind_before = 0
        """How many of them came before the current connection."""
        self._answering_since: Optional[float] = None
        """
        When the message the observed loop is reading or answering
        began: the first bytes of its frame, if the session tells.
        """
        self._offered: Dict[Hash, bytes] = {}
        self._next_request_id = 1
        self._unanswered: Dict[int, FrozenSet[Hash]] = {}
        """
        The hashes of each request the client has not answered.

        All of the current generation: a request is registered only
        while its generation is observed and dropped when that ends.
        """
        self._awaited: Dict[int, List[bytes] | UndecodableMessage | None] = {}
        """What came back for each request a `fetch` call is waiting on."""
        self._gossip_handlers: Dict[
            int, Callable[[RLPxSession, bytes], None]
        ] = {
            MessageCode.TRANSACTIONS: self._on_transactions,
            MessageCode.NEW_POOLED_TRANSACTION_HASHES: self._on_announcement,
            MessageCode.GET_POOLED_TRANSACTIONS: self._on_request,
            MessageCode.POOLED_TRANSACTIONS: self._on_reply,
        }

    @property
    def observing(self) -> bool:
        """Whether a connected session's message loop is being run."""
        return self._observed is not None

    def _begin_session(self) -> None:
        """Begin a new generation; the caller holds the lock."""
        if self._observed is not None:
            self._end(REPLACED)
        self._generation += 1

    def _end(self, reason: str) -> None:
        """
        Record the end of the current generation; the caller holds the
        lock.

        Its unanswered requests go with it: a reply in a later session
        answers none of them. A reply already delivered to its `fetch`
        stands.
        """
        self._ends[self._generation] = SessionEnd(reason, time.monotonic())
        self._observed = None
        self._answering_since = None
        self._unanswered.clear()
        for request_id in [
            waiting
            for waiting, reply in self._awaited.items()
            if reply is None
        ]:
            del self._awaited[request_id]
        self.statistics.record(f"session ended: {reason}")
        self._gossip.notify_all()

    def _unobserved(self, generation: int) -> Optional[SessionEnd]:
        """
        Return why `generation` is not observed, or `None` while it is.

        The caller holds the lock.
        """
        end = self._ends.get(generation)
        if end is not None:
            return end
        if generation == self._generation and self._observed is not None:
            return None
        return SessionEnd(NEVER_STARTED, time.monotonic())

    def connect(
        self, chain: Chain, timeout: float = HANDSHAKE_TIMEOUT
    ) -> None:
        """
        Dial as `MockPeer` does; the session is a new generation.

        A new connection is also the one thing that ends blindness.
        """
        with self._lifecycle:
            with self._gossip:
                self._begin_session()
            super().connect(chain, timeout=timeout)
            with self._gossip:
                self._blind_before = len(self._blind)

    def reconnect(
        self, chain: Chain, timeout: float = HANDSHAKE_TIMEOUT
    ) -> None:
        """Redial as `MockPeer` does, as one step nothing cuts into."""
        with self._lifecycle:
            super().reconnect(chain, timeout=timeout)

    def _begin_observing(self) -> None:
        """
        Mark the connected session as the one whose loop runs.

        A session `connect` just made keeps its generation; starting
        over one that was already started or ended begins another.
        """
        session = self._live_session()
        with self._gossip:
            if self._observed is not None or self._generation in self._ends:
                self._begin_session()
            self._observed = session

    def start(self) -> None:
        """Start the message loop of the connected session."""
        with self._lifecycle:
            self._begin_observing()
            try:
                super().start()
            except BaseException:
                with self._gossip:
                    self._end("the message loop could not be started")
                raise

    def close(self) -> None:
        """
        Close as `MockPeer` does, and record the end if no loop did.

        Recorded after the close: nothing is observed after `at`, and
        until the loop has stopped something may be. Recorded under the
        lifecycle lock, so no dial begins between the two.
        """
        with self._lifecycle:
            super().close()
            with self._gossip:
                if self._generation not in self._ends:
                    self._end(CLOSED)

    def _run(
        self,
        session: Optional[RLPxSession],
        stop: threading.Event,
        dead: threading.Event,
    ) -> None:
        """Run `MockPeer`'s loop, then record why and when it ended."""
        assert session is not None
        watch = _WatchedSession(self, session)
        try:
            # The loop only reads and closes the session it is given.
            super()._run(watch, stop, dead)  # type: ignore[arg-type]
        finally:
            reason = CLOSED if stop.is_set() else watch.ended_by
            with self._gossip:
                # A loop that outlived its session (see `MockPeer.start`)
                # does not speak for the redialed one.
                if session is self._observed:
                    self._end(reason)

    def _mark_busy(self, session: RLPxSession, busy: bool) -> None:
        """
        Note that the loop of `session` is inside one message, or left it.

        It is inside from the first bytes of the message's frame until
        it has answered the message and comes back to read.
        """
        with self._gossip:
            if session is self._observed:
                self._answering_since = time.monotonic() if busy else None

    def _handle(self, session: RLPxSession, code: int, payload: bytes) -> None:
        """
        Answer one message, handling transaction gossip here.

        A gossip message that does not decode is recorded and the
        session kept; every other message keeps `MockPeer`'s policy.
        """
        watch = session if isinstance(session, _WatchedSession) else None
        if watch is not None:
            session = watch.session
        try:
            handler = self._gossip_handlers.get(code)
            if handler is None:
                super()._handle(session, code, payload)
            else:
                try:
                    handler(session, payload)
                except ProtocolError as error:
                    self._record_undecodable(
                        session, code, str(error), payload
                    )
        except Exception as error:
            if watch is not None:
                watch.ended_by = f"message {code:d} failed: {error!r}"
            raise
        if watch is not None and code == MessageCode.DISCONNECT:
            watch.ended_by = (
                f"the client disconnected (reason {self.disconnect_reason})"
            )

    def _record_undecodable(
        self,
        session: RLPxSession,
        code: int,
        reason: str,
        payload: Optional[bytes],
    ) -> None:
        """
        Record a gossip message that was read but could not be decoded.

        An undecodable reply also ends the `fetch` it answers; when its
        request identifier cannot be read either, it may answer any, so
        it ends every `fetch` in flight. One that may have named a
        transaction leaves the session blind. A message a loop read
        after its session was replaced is recorded as such and touches
        nothing of the observed session.
        """
        with self._gossip:
            observed = session is self._observed
            message = UndecodableMessage(code, reason, observed)
            self._undecodable.append(message)
            self.statistics.record(
                f"undecodable message {code:d}: {reason}"
                + ("" if observed else " (from an old session)")
            )
            if observed and code in SIGHTING_CODES:
                self._blind.append(message)
            if observed and code == MessageCode.POOLED_TRANSACTIONS:
                request_id = (
                    None if payload is None else peek_request_id(payload)
                )
                if request_id is None:
                    answered = list(self._awaited)
                else:
                    self._unanswered.pop(request_id, None)
                    answered = [request_id]
                for waiting in answered:
                    # A reply already delivered to its fetch stands.
                    if (
                        waiting in self._awaited
                        and self._awaited[waiting] is None
                    ):
                        self._awaited[waiting] = message
                self._gossip.notify_all()
        logger.warning(
            "Kept the session after undecodable message %d: %s", code, reason
        )

    def _sight(self, hashes: Sequence[Hash], announced: bool) -> None:
        """Record each hash's first sighting; the caller holds the lock."""
        now = time.monotonic()
        for seen in hashes:
            self._sightings.setdefault(seen, Sighting(announced, now))
        self._gossip.notify_all()

    def _on_transactions(self, session: RLPxSession, payload: bytes) -> None:
        """Record the transactions of a Transactions message."""
        del session
        hashes = [
            self.transaction_hash(tx) for tx in decode_transactions(payload)
        ]
        with self._gossip:
            self._sight(hashes, announced=False)
            self.statistics.record(f"transactions: {len(hashes)} in full")

    def _on_announcement(self, session: RLPxSession, payload: bytes) -> None:
        """Record an announcement and, unless told not to, fetch it."""
        announcements = decode_new_pooled_transaction_hashes(payload)
        hashes = [entry.hash for entry in announcements]
        with self._gossip:
            self._sight(hashes, announced=True)
            self.statistics.record(f"announcement of {len(hashes)} hashes")
            request_id = None
            # A loop that outlived its session fetches nothing: its
            # request would belong to no generation.
            if self.fetch_announced and hashes and session is self._observed:
                request_id = self._register(hashes, awaited=False)
        if request_id is not None:
            self._send_request(session, request_id, hashes)

    def _register(self, hashes: Sequence[Hash], awaited: bool) -> int:
        """
        Register a request of the observed session; return its id.

        The caller holds the lock it found the session observed under,
        and registers before the write: the reply may come at once.
        """
        request_id = self._next_request_id
        self._next_request_id += 1
        self._unanswered[request_id] = frozenset(hashes)
        if awaited:
            self._awaited[request_id] = None
        self.statistics.record(
            f"request {request_id}: {len(hashes)} pooled transactions"
        )
        return request_id

    def _send_request(
        self, session: RLPxSession, request_id: int, hashes: Sequence[Hash]
    ) -> None:
        """Send GetPooledTransactions for a registered request."""
        try:
            session.write_message(
                MessageCode.GET_POOLED_TRANSACTIONS,
                encode_get_pooled_transactions(request_id, hashes),
            )
        except BaseException:
            # A request that was never sent has no reply to wait for.
            self._unanswered.pop(request_id, None)
            self._awaited.pop(request_id, None)
            raise

    def _on_reply(self, session: RLPxSession, payload: bytes) -> None:
        """
        Record the reply to a request this peer made, and no other.

        Only a transaction the request asked for counts as served, and
        only a request of the session the reply came on: every other
        transaction is recorded as unasked.
        """
        request_id, transactions = decode_pooled_transactions(payload)
        with self._gossip:
            asked = None
            if session is self._observed:
                asked = self._unanswered.pop(request_id, None)
            if asked is None:
                for transaction in transactions:
                    self._unasked[self.transaction_hash(transaction)] = (
                        transaction
                    )
                self.statistics.record(
                    f"unrequested reply {request_id} "
                    f"({len(transactions)} transactions) ignored"
                )
            else:
                served = []
                for transaction in transactions:
                    returned = self.transaction_hash(transaction)
                    if returned in asked:
                        self._served[returned] = transaction
                        served.append(transaction)
                    else:
                        self._unasked[returned] = transaction
                if request_id in self._awaited:
                    self._awaited[request_id] = served
                    self._gossip.notify_all()
                unasked = len(transactions) - len(served)
                self.statistics.record(
                    f"request {request_id} -> {len(served)} transactions"
                    + (f", {unasked} more not asked for" if unasked else "")
                )
        if asked is None:
            logger.warning(
                "Ignored PooledTransactions for request %d, which this "
                "peer did not make in this session or the client already "
                "answered",
                request_id,
            )

    def _on_request(self, session: RLPxSession, payload: bytes) -> None:
        """Answer GetPooledTransactions with what this peer offered."""
        request_id, hashes = decode_get_pooled_transactions(payload)
        held = [
            self._offered[wanted]
            for wanted in hashes
            if wanted in self._offered
        ]
        with self._gossip:
            self._requested_by_client.extend(hashes)
            self.statistics.record(
                f"pooled transactions for {len(hashes)} hashes -> "
                f"{len(held)} held"
            )
        session.write_message(
            MessageCode.POOLED_TRANSACTIONS,
            encode_pooled_transactions(request_id, held),
        )

    def _live_session(self) -> RLPxSession:
        """Return the connected session."""
        session = self._session
        assert session is not None, "the peer is not connected"
        return session

    def _offer(self, transactions: Sequence[bytes]) -> None:
        """
        Hold `transactions` to serve them when the client asks.

        No lock: entries are only ever added, one atomic insert each,
        and before the write that tells the client of them.
        """
        for transaction in transactions:
            self._offered[self.transaction_hash(transaction)] = transaction

    def send_transactions(self, transactions: Sequence[bytes]) -> None:
        """
        Send `transactions` to the client in full; serve them when asked.

        An empty transaction raises `ValueError` before anything is sent.
        """
        session = self._live_session()
        for transaction in transactions:
            transaction_type(transaction)  # refuses an empty transaction
        self._offer(transactions)
        session.write_message(
            MessageCode.TRANSACTIONS, encode_transactions(transactions)
        )
        with self._gossip:
            self.statistics.record(
                f"sent {len(transactions)} transactions in full"
            )

    def announce_transactions(self, transactions: Sequence[bytes]) -> None:
        """
        Announce `transactions` by hash and serve them when asked.

        An empty transaction raises `ValueError` before anything is sent.
        """
        session = self._live_session()
        protocol = self.protocol
        assert protocol is not None, "no eth version negotiated"
        payload = protocol.encode_new_pooled_transaction_hashes(
            [
                TransactionAnnouncement(
                    transaction_type=transaction_type(transaction),
                    size=len(transaction),
                    hash=self.transaction_hash(transaction),
                )
                for transaction in transactions
            ]
        )
        self._offer(transactions)
        session.write_message(
            MessageCode.NEW_POOLED_TRANSACTION_HASHES, payload
        )
        with self._gossip:
            self.statistics.record(f"announced {len(transactions)} hashes")

    @staticmethod
    def _as_hash(value: Hash | bytes) -> Hash:
        """Return `value` as a `Hash`, refusing what is not one."""
        if not isinstance(value, bytes):
            raise TypeError(
                "a transaction hash is a Hash or 32 bytes, not "
                f"{type(value).__name__}"
            )
        if len(value) != Hash.byte_length:
            raise ValueError(
                f"a transaction hash is {Hash.byte_length} bytes, not "
                f"{len(value)}"
            )
        return value if isinstance(value, Hash) else Hash(value)

    def fetch(
        self, hashes: Sequence[Hash | bytes], timeout: float
    ) -> Optional[List[bytes]]:
        """
        Ask the client for `hashes`; return those of them it returned.

        `None` means the session lived and the client sent no reply to
        this request within `timeout` seconds. An empty list is an
        answer: the client holds none of them. A reply that could not be
        decoded raises `ProtocolError`. A session that is not observed
        (never started, ended, or replaced by a redial), or stops being
        so during the wait, raises `ObserverDeadError`; so does a
        request the socket refused, which ends the session. With no
        reply and the message loop stalled inside one message when the
        wait ends (see the class), `ObserverBlindError` is raised: it
        read nothing.

        A blind session still answers: blindness is about messages that
        may have named a transaction, and `None` here speaks only of
        the reply. A reply already in hand is returned whatever became
        of the session.

        The call can outlast `timeout`: the request is written first,
        and that write waits behind one the message loop has under way,
        for as long as the socket lets a write take
        (`FRAME_READ_TIMEOUT`).
        """
        wanted = [self._as_hash(asked) for asked in hashes]
        with self._gossip:
            generation = self._generation
            end = self._unobserved(generation)
            if end is not None:
                raise ObserverDeadError(end)
            session = self._observed
            request_id = self._register(wanted, awaited=True)
        assert session is not None
        try:
            self._send_request(session, request_id, wanted)
        except OSError as error:
            with self._gossip:
                # After a failed write the stream is out of step.
                if session is self._observed:
                    self._end(f"request failed: {error!r}")
                raise ObserverDeadError(self._ends[generation]) from error
        with self._gossip:
            self._gossip.wait_for(
                lambda: (
                    self._awaited.get(request_id) is not None
                    or self._unobserved(generation) is not None
                ),
                timeout,
            )
            reply = self._awaited.pop(request_id, None)
            if isinstance(reply, UndecodableMessage):
                raise ProtocolError(
                    f"the reply to request {request_id} could not be "
                    f"decoded: {reply.reason}"
                )
            if reply is None:
                end = self._unobserved(generation)
                if end is not None:
                    raise ObserverDeadError(end)
                self._refuse_if_stalled()
            return reply

    def _refuse_if_stalled(self) -> None:
        """
        Raise if the loop has been inside one message for too long.

        Called as a wait ends with no result; the caller holds the lock.
        """
        since = self._answering_since
        if since is None:
            return
        stalled = time.monotonic() - since
        if stalled >= STALL_MINIMUM:
            raise ObserverBlindError(
                "the message loop was still reading or answering one "
                f"message when the wait ended, {stalled:.2f} s after "
                "that message began"
            )

    def wait_for(
        self, wanted: Hash | bytes, timeout: float
    ) -> Optional[Sighting]:
        """
        Return the sighting of `wanted`, waiting up to `timeout` seconds.

        `None` means the session was observed for the whole wait and
        the client did not tell this peer about it in time. A recorded
        sighting is always returned, whatever became of the session
        since. With no sighting and the session not observed (never
        started, ended, or replaced by a redial), before or during the
        wait, `ObserverDeadError` is raised at once, blind or not. With
        no sighting on a session that could not see (see the class),
        `ObserverBlindError` is raised when the wait is over; it
        carries every undecodable message of the session if there is
        one, and speaks of a stalled loop only if there is none.
        """
        wanted = self._as_hash(wanted)
        with self._gossip:
            generation = self._generation
            self._gossip.wait_for(
                lambda: (
                    wanted in self._sightings
                    or self._unobserved(generation) is not None
                ),
                timeout,
            )
            sighting = self._sightings.get(wanted)
            if sighting is None:
                end = self._unobserved(generation)
                if end is not None:
                    raise ObserverDeadError(end)
                missed = tuple(self._blind[self._blind_before :])
                if missed:
                    raise ObserverBlindError(
                        f"{len(missed)} undecodable message(s) in this "
                        "session may have named the transaction",
                        missed,
                    )
                self._refuse_if_stalled()
            return sighting

    def sighting(self, wanted: Hash | bytes) -> Optional[Sighting]:
        """Return the sighting of `wanted` so far, without waiting."""
        # One atomic read of one container needs no lock.
        return self._sightings.get(self._as_hash(wanted))

    def was_served(self, wanted: Hash | bytes) -> bool:
        """Whether the client returned `wanted` when this peer asked for it."""
        # One atomic read of one container needs no lock.
        return self._as_hash(wanted) in self._served

    def session_end(self) -> Optional[SessionEnd]:
        """
        Return why and when the current session ended, if it has.

        Nothing after `at` was observed: that time is no evidence.
        `None` does not mean the peer observes, since a session that
        was never started has no end either; ask `observing`.
        """
        with self._gossip:
            return self._ends.get(self._generation)

    def blind_count(self) -> int:
        """
        Return how many messages that may have named a transaction the
        observed sessions could not decode, over the peer's lifetime.

        It only grows. If it differs across a window, the peer was
        blind in it, and seeing nothing there is no evidence.
        """
        # One atomic read of one container needs no lock.
        return len(self._blind)

    def snapshot(self) -> GossipRecords:
        """
        Return a copy of the records, taken over the peer's lifetime.

        Taken under the lock, so records one message wrote together are
        seen together. Its `blind_count` is the lifetime count too.
        """
        with self._gossip:
            return GossipRecords(
                sightings=dict(self._sightings),
                served=dict(self._served),
                unasked=dict(self._unasked),
                requested_by_client=list(self._requested_by_client),
                undecodable=list(self._undecodable),
                session_end=self._ends.get(self._generation),
                blind_count=len(self._blind),
            )
