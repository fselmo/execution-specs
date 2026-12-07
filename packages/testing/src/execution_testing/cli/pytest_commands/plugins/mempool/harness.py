"""
Drive one live client's transaction pool and watch it as a devp2p peer.

Transactions go in over `eth_sendRawTransaction`, which returns once the
pool has decided. What the pool decided is never read from that reply:
it is read at an observing peer, as what the client announces to it and
what the client returns when asked by hash.
"""

import importlib
import os
import time
from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Sequence,
    Tuple,
)

import requests
from ethereum_spec_tools.forks import Hardfork
from ethereum_types.bytes import Bytes as EthBytes
from hive.client import Client, ClientType
from hive.testing import HiveTest

from execution_testing.base_types import Address, Bytes, Hash
from execution_testing.devp2p.chain import Chain
from execution_testing.devp2p.gossip import (
    GossipPeer,
    ObserverBlindError,
    ObserverDeadError,
)
from execution_testing.devp2p.protocol import ForkSchedule, ProtocolError
from execution_testing.fixtures.blockchain import (
    FixtureHeader,
    PayloadAttributes,
)
from execution_testing.forks import Fork, TransitionFork
from execution_testing.forks.transition_base_fork import TransitionBaseClass
from execution_testing.rpc import EngineRPC, EthRPC, TestingRPC
from execution_testing.rpc.rpc_types import (
    ForkchoiceState,
    GetPayloadResponse,
    JSONRPCError,
    PayloadStatusEnum,
)
from execution_testing.test_types import (
    EOA,
    Account,
    Alloc,
    Transaction,
)
from execution_testing.vm import Op

from ..execute.rpc.hive import (
    build_client_files,
    build_client_genesis_dict,
    build_hive_environment,
)

RPC_START_TIMEOUT = 90.0
DIAL_TIMEOUT = 30.0
TWIN_TIMEOUT = 8.0
"""
Seconds to wait for a transaction expected pending to reach the
observer, and by default for a pool to agree with a new head.
"""
SEND_TIMEOUT = 30.0
SETTLE = 2.0
"""
Seconds the observer keeps listening for a transaction expected absent
after the pending ones were sighted.
"""
FETCH_TIMEOUT = 5.0
METHOD_NOT_FOUND = -32601
WARM_UP_WAIT = 2.0
"""Seconds to wait for each warm-up transaction to be announced."""
LANES = ("rpc", "peer")
"""
How a transaction is handed to the client: over
`eth_sendRawTransaction`, or in full from a second devp2p peer.
"""
SENT_AS_PEER = "sent as a peer"

NEVER_ANNOUNCED = "NEVER-ANNOUNCED"

AS_EXPECTED = "AS-EXPECTED"
HELD_FORBIDDEN = "HELD-FORBIDDEN"
"""The client holds a transaction expected absent, or too many of a group."""
MISSING_PENDING = "MISSING-PENDING"
"""The client does not hold a transaction expected pending."""
INCONCLUSIVE = "INCONCLUSIVE"
"""The run could not tell what the client holds."""
UNSUPPORTED = "UNSUPPORTED"
"""The client cannot perform a step of the fixture."""

FAILING = (HELD_FORBIDDEN, MISSING_PENDING, INCONCLUSIVE)
"""
Outcomes that fail a test. A missing pending transaction fails even
though no rule obliges a client to take it: the fixture expects it, and
a client that takes nothing would otherwise pass for one never tested.
"""

ANNOUNCED_FORBIDDEN = "announced a transaction expected absent"
SERVED_FORBIDDEN = "returned by hash a transaction expected absent"
OVER_LIMIT = "holds more of a group than its limit"
NOT_ADMITTED = "refused a transaction expected pending"
TWIN_UNSEEN = "accepted a transaction expected pending, never showed it"
BOTH_SILENT = "never showed a transaction expected pending"
POOL_EMPTIED = "dropped a transaction expected to stay pending"
UNREADABLE = "a submission never arrived, or the observer got no answer"
WRONG_BLOCK = "built a step's block from its pool, and not as asked"
BLOCK_ALTERED = "given a step's block, built another"
BLOCK_FAILED = "a transaction of a step's block did not succeed"
BLOCK_UNCONFIRMED = "no receipt status for a transaction of a step's block"
HEAD_DIFFERS = "the new head is not the block the fixture was filled with"

OUTCOME_OF = {
    AS_EXPECTED: AS_EXPECTED,
    ANNOUNCED_FORBIDDEN: HELD_FORBIDDEN,
    SERVED_FORBIDDEN: HELD_FORBIDDEN,
    OVER_LIMIT: HELD_FORBIDDEN,
    NOT_ADMITTED: MISSING_PENDING,
    TWIN_UNSEEN: MISSING_PENDING,
    BOTH_SILENT: MISSING_PENDING,
    POOL_EMPTIED: MISSING_PENDING,
    UNREADABLE: INCONCLUSIVE,
    BLOCK_FAILED: INCONCLUSIVE,
    BLOCK_UNCONFIRMED: INCONCLUSIVE,
    HEAD_DIFFERS: INCONCLUSIVE,
    BLOCK_ALTERED: INCONCLUSIVE,
    WRONG_BLOCK: UNSUPPORTED,
}
"""The outcome of a test, by what was seen at the step that ended it."""

OBSERVER_ERRORS = (ObserverDeadError, ObserverBlindError, ProtocolError)
"""Raised when the observer cannot say what the client did."""


class _GenesisHead:
    """Stand in for `Chain.head` on a chain with no blocks."""

    def __init__(self, genesis: FixtureHeader) -> None:
        self.header = genesis
        self.number = 0
        self.block_hash = genesis.block_hash


class GenesisChain(Chain):
    """A chain whose head is its genesis."""

    @property
    def head(self) -> Any:
        """Return the genesis as the head block."""
        return _GenesisHead(self.genesis)


WARM_UP_COUNT = 9
"""One of them is kept back as the canary of a fixture without steps."""
WARM_UP_SINK = Address(0x9C01_0000_0000_0000_0000_0000_0000_0000_0000_0001)
WARM_UP_KEY = 0x9C01 << 64


def hash_function(fork: Fork | TransitionFork) -> Callable[[bytes], Hash]:
    """
    Return the function that names a transaction of `fork` by its bytes.

    It is the execution specification's own: a fork may define the hash
    of a transaction type as something else than the hash of its bytes.
    """
    specifications = {
        hardfork.title_case_name.replace(" ", "").lower(): hardfork.name
        for hardfork in Hardfork.discover()
    }
    if issubclass(fork, TransitionBaseClass):
        raise LookupError(f"{fork.name()} is two forks: name one of them")
    # A fork that only changes parameters runs as the fork it is built on.
    for name in (fork.name(), fork.transition_tool_name()):
        if name.lower() in specifications:
            break
    else:
        raise LookupError(f"no execution specification for {fork.name()}")
    module = importlib.import_module(
        f"{specifications[name.lower()]}.transactions"
    )
    if not hasattr(module, "decode_transaction"):
        # Before typed transactions the specification hashes a decoded
        # transaction, and would hash these bytes as a byte string.
        raise LookupError(
            f"{fork.name()} does not name a transaction by its bytes"
        )
    spec_hash = module.get_transaction_hash
    return lambda raw: Hash(spec_hash(EthBytes(raw)))


def warm_up_transactions(
    chain_id: int,
) -> Tuple[List[Bytes], Dict[Address, Account | None]]:
    """
    Return plain transfers every client takes, each from a sender of
    its own, and the accounts they need at genesis.

    They are of no fork's new transaction type, so that what a client
    makes of them says nothing about the rules under test.
    """
    accounts: Dict[Address, Account | None] = {
        WARM_UP_SINK: Account(nonce=1, code=Op.STOP)
    }
    transactions = []
    for index in range(WARM_UP_COUNT):
        sender = EOA(key=WARM_UP_KEY + index + 1, nonce=0)
        accounts[Address(sender)] = Account(balance=10**18)
        tx = Transaction(
            ty=2,
            chain_id=chain_id,
            sender=sender,
            nonce=0,
            to=WARM_UP_SINK,
            gas_limit=100_000,
            max_fee_per_gas=10**11,
            max_priority_fee_per_gas=2 * 10**9,
        )
        transactions.append(Bytes(tx.with_signature_and_sender().rlp()))
    return transactions, accounts


@dataclass
class Submission:
    """What `eth_sendRawTransaction` answered; evidence, not the verdict."""

    hash: Hash
    reply: Optional[str] = None
    error: Optional[str] = None
    """What the client answered when it refused the transaction."""
    failed: Optional[str] = None
    """Why the transaction never reached the client, if it did not."""
    seconds: float = 0.0
    lane: str = "rpc"


@dataclass
class Side:
    """What was seen of one transaction."""

    submission: Submission
    announced: Optional[bool] = None
    """Whether the client told the observer of it, in full or by hash."""
    served: Optional[bool] = None
    """Whether the client returned it when the observer asked by hash."""
    sighted_after: Optional[float] = None


def expect_outcome(
    pending: Sequence[Side],
    not_pending: Sequence[Side],
    limits: Sequence[Tuple[int, Sequence[Side]]],
    held_before: Sequence[Hash] = (),
) -> str:
    """
    Say what was seen at one `expect` step of a fixture: `AS_EXPECTED`
    or one of the keys of `OUTCOME_OF`.

    A side expected pending shows the observer could see; one expected
    absent, or bounded by a limit, must not be held. `held_before` are
    transactions an earlier step saw pending, and every transaction
    submitted before the last new head: their old announcements say
    nothing now, so only what is served by hash counts for them.
    """
    sides = [
        *pending,
        *not_pending,
        *(s for _, group in limits for s in group),
    ]
    if any(side.submission.failed for side in sides):
        return UNREADABLE

    def announced(side: Side) -> bool:
        return bool(side.announced) and side.submission.hash not in held_before

    if any(announced(side) for side in not_pending):
        return ANNOUNCED_FORBIDDEN
    if any(side.served for side in not_pending):
        return SERVED_FORBIDDEN
    for most, group in limits:
        if sum(1 for side in group if side.served) > most:
            return OVER_LIMIT
        if sum(1 for side in group if announced(side)) > most:
            return OVER_LIMIT
    for side in pending:
        if side.served is None:
            return UNREADABLE
        if side.submission.hash in held_before:
            if side.served:
                continue
            if side.submission.error is not None:
                return NOT_ADMITTED
            return POOL_EMPTIED
        if side.served and side.announced:
            continue
        answer = side.submission
        if answer.lane != "rpc":
            return BOTH_SILENT
        if answer.error is not None:
            return NOT_ADMITTED
        return TWIN_UNSEEN if answer.reply is not None else UNREADABLE
    return AS_EXPECTED


class PoolClient:
    """One started client, its RPCs and the peers that observed its pool."""

    def __init__(
        self,
        hive_test: HiveTest,
        client_type: ClientType,
        fork: Fork,
        alloc: Alloc,
        genesis: FixtureHeader,
        lane: str,
        chain_id: int,
        canary: Bytes,
    ) -> None:
        """Start the client on `genesis`, make that its head, and dial."""
        if lane not in LANES:
            raise ValueError(f"lane is {lane!r}, not one of {LANES}")
        self.lane = lane
        self.chain_id = chain_id
        self.submissions: List[Submission] = []
        self.canary = canary
        """
        A transaction every client takes, not yet sent: seen after a
        transaction expected absent, it shows the observer could see.
        """
        self.sender: Optional[GossipPeer] = None
        self.senders: List[GossipPeer] = []
        self.fork = fork
        self.transaction_hash = hash_function(fork)
        self.genesis = genesis
        self.chain = GenesisChain(genesis, [])
        environment = build_hive_environment(fork, chain_id)
        # hive client scripts default the network id to 1337.
        environment["HIVE_NETWORK_ID"] = str(chain_id)
        client = hive_test.start_client(
            client_type=client_type,
            environment=environment,
            files=build_client_files(
                build_client_genesis_dict(alloc, genesis)
            ),
        )
        if client is None:
            raise RuntimeError(f"hive could not start {client_type.name}")
        self.client: Client = client
        self.observer: Optional[GossipPeer] = None
        self.observers: List[GossipPeer] = []
        self.redials = 0
        self.built_from_pool = False
        try:
            self.eth = EthRPC(f"http://{client.ip}:8545")
            self.engine = EngineRPC(f"http://{client.ip}:8551")
            self._await_genesis()
            self._set_head(genesis.block_hash)
            self.ensure_observer()
        except BaseException:
            self.close()
            raise

    def _await_genesis(self) -> None:
        """Wait for the RPC and check the client runs our genesis."""
        deadline = time.monotonic() + RPC_START_TIMEOUT
        while True:
            try:
                block = self.eth.get_block_by_number(0)
                assert block is not None
                break
            except Exception as error:
                if time.monotonic() > deadline:
                    raise RuntimeError(
                        f"no RPC answer from the client: {error!r}"
                    ) from error
                time.sleep(0.1)
        if Hash(block["hash"]) != self.genesis.block_hash:
            raise RuntimeError(
                f"the client's genesis is {block['hash']}, not "
                f"{self.genesis.block_hash}"
            )

    def _set_head(self, block_hash: Hash) -> None:
        """Make `block_hash` the head: a pool takes nothing without one."""
        version = self.fork.engine_forkchoice_updated_version()
        assert version is not None
        response = self.engine.forkchoice_updated(
            ForkchoiceState(head_block_hash=block_hash), None, version=version
        )
        status = response.payload_status.status
        if status != PayloadStatusEnum.VALID:
            raise RuntimeError(f"forkchoice update answered {status}")

    def _dial(self) -> GossipPeer:
        """Connect an observing peer and start its message loop."""
        enode = self.client.enode()
        peer = GossipPeer(
            host=str(self.client.ip),
            port=enode.port,
            remote_public_key=bytes.fromhex(enode.id),
            private_key=os.urandom(32),
            network_id=self.chain_id,
            transaction_hash=self.transaction_hash,
            # Every fork of the network is active at genesis.
            fork_schedule=ForkSchedule(),
        )
        deadline = time.monotonic() + DIAL_TIMEOUT
        while True:
            try:
                peer.connect(self.chain)
                break
            except Exception:
                if time.monotonic() >= deadline:
                    peer.close()
                    raise
                time.sleep(0.25)
        try:
            peer.start()
        except BaseException:
            peer.close()
            raise
        return peer

    def ensure_observer(self) -> GossipPeer:
        """
        Return an observing peer, dialing a new one if the last died.

        A dead one is closed and kept in `observers` with its records.
        """
        if self.observer is None or not self.observer.observing:
            if self.observer is not None:
                self.observer.close()
                self.redials += 1
            self.observer = self._dial()
            self.observers.append(self.observer)
        return self.observer

    def not_taken(self) -> Dict[str, int]:
        """Count, by what was answered, the submissions the client lacks."""
        counts: Dict[str, int] = {}
        for submission in self.submissions:
            if submission.error is not None:
                why = f"refused: {submission.error}"
            elif submission.failed is not None:
                why = f"never arrived: {submission.failed}"
            else:
                continue
            counts[why] = counts.get(why, 0) + 1
        return counts

    def sighted(self, wanted: Hash) -> bool:
        """Whether any observer of this client was ever told of `wanted`."""
        return any(
            observer.sighting(wanted) is not None
            for observer in self.observers
        )

    def warm_up(self, eligible: Sequence[Bytes]) -> Optional[int]:
        """
        Submit `eligible` one by one until the observer is told of one.

        Return how many it took, or `None` if none was announced. A
        client may not announce what it takes in the first seconds
        after a peer connects (nethermind d087d9a2ac: about five), and
        that must not be read as silence about a transaction.
        """
        observer = self.ensure_observer()
        for count, raw in enumerate(eligible, start=1):
            submission = self.submit(raw)
            if observer.wait_for(submission.hash, WARM_UP_WAIT) is not None:
                return count
        return None

    def ensure_sender(self) -> GossipPeer:
        """
        Return the peer transactions are sent from, dialing if needed.

        It is never the observer: a client does not announce a
        transaction to the peer it came from. A client may drop a
        peer over what it sent; the dropped one is kept in `senders`.
        """
        if self.sender is None or not self.sender.observing:
            if self.sender is not None:
                self.sender.close()
            self.sender = self._dial()
            self.senders.append(self.sender)
        return self.sender

    def _send_once(self, raw: Bytes) -> Dict[str, Any]:
        """
        Send `raw` with `eth_sendRawTransaction`, once.

        The RPC classes send a request again when its reply is lost,
        and a client answers the second copy "already known": a
        refusal that is none.
        """
        response = requests.post(
            f"http://{self.client.ip}:8545",
            json=dict(
                jsonrpc="2.0",
                id=1,
                method="eth_sendRawTransaction",
                params=[raw.hex()],
            ),
            timeout=SEND_TIMEOUT,
        )
        try:
            answer = response.json()
        except ValueError:
            answer = None
        if not isinstance(answer, dict) or answer.get("id") != 1:
            # Not an answer to this request: the status says why, if
            # anything does.
            response.raise_for_status()
            raise ValueError(f"not a JSON-RPC reply: {answer!r}"[:200])
        refusal, taken = answer.get("error"), answer.get("result")
        # A refusal is one whatever status it came with, and whether
        # or not a null `result` rides along.
        if refusal is not None and taken is None:
            return dict(error=refusal)
        if isinstance(taken, str) and refusal is None:
            return dict(result=taken)
        raise ValueError(f"not a JSON-RPC reply: {answer!r}"[:200])

    def submit(self, raw: Bytes) -> Submission:
        """
        Hand `raw` to the client by this client's lane.

        Record the RPC reply, the client's refusal, or why the send
        failed. A peer gets no reply.
        """
        submission = Submission(
            hash=self.transaction_hash(raw), lane=self.lane
        )
        started = time.monotonic()
        try:
            if self.lane == "peer":
                try:
                    self.ensure_sender().send_transactions([raw])
                except OSError:
                    # The client dropped the sender since it was
                    # last looked at: send once more from a new one.
                    self.ensure_sender().send_transactions([raw])
                submission.reply = SENT_AS_PEER
            else:
                answer = self._send_once(raw)
                if "error" in answer:
                    submission.error = str(answer["error"])[:400]
                else:
                    submission.reply = str(answer["result"])
        except Exception as error:
            submission.failed = f"{type(error).__name__}: {error}"[:400]
        submission.seconds = time.monotonic() - started
        self.submissions.append(submission)
        return submission

    def advance_head(
        self,
        timestamp: int,
        transactions: Optional[Sequence[Bytes]] = None,
        fee_recipient: Optional[Address] = None,
    ) -> List[Bytes]:
        """
        Have the client build a block stamped `timestamp` and make it
        the head; return the block's transactions.

        The block is built from the pool through the Engine API, or
        from exactly `transactions` through `testing_buildBlockV1` when
        they are given, which leaves everything else pending. A client
        without that method builds from the pool all the same;
        `built_from_pool` says which it was.
        """
        head = self.eth.get_block_by_number("latest")
        assert head is not None
        fork = self.fork
        slot_number = None
        if fork.engine_payload_attribute_slot_number():
            slot_number = int(head["slotNumber"], 16) + 1
        attributes = PayloadAttributes.for_fork(
            fork,
            timestamp=timestamp,
            target_gas_limit=int(head["gasLimit"], 16),
            slot_number=slot_number,
            suggested_fee_recipient=fee_recipient,
        )
        new_version = fork.engine_new_payload_version()
        assert new_version is not None
        self.built_from_pool = transactions is None
        if transactions is not None:
            try:
                with TestingRPC(f"http://{self.client.ip}:8545") as testing:
                    built = testing.build_block(
                        Hash(head["hash"]), attributes, list(transactions)
                    )
            except JSONRPCError as error:
                if error.code != METHOD_NOT_FOUND:
                    raise
                # No testing namespace on this client: the block comes
                # from the pool, and the caller must look at what is in it.
                self.built_from_pool = True
        if self.built_from_pool:
            built = self._build_from_pool(Hash(head["hash"]), attributes)
        payload = built.execution_payload
        arguments: List[Any] = [payload]
        if built.blobs_bundle is not None:
            arguments.append(built.blobs_bundle.blob_versioned_hashes())
        if attributes.parent_beacon_block_root is not None:
            arguments.append(attributes.parent_beacon_block_root)
        if built.execution_requests is not None:
            arguments.append(built.execution_requests)
        status = self.engine.new_payload(*arguments, version=new_version)
        if status.status != PayloadStatusEnum.VALID:
            raise RuntimeError(
                f"the client called its own block {status.status}: "
                f"{status.validation_error}"
            )
        self._set_head(payload.block_hash)
        return [Bytes(tx) for tx in payload.transactions]

    def head_values(self) -> Dict[str, Optional[int]]:
        """Return what the head says of itself that a pool validates by."""
        head = self.eth.get_block_by_number("latest")
        assert head is not None
        return {
            name: None if head.get(key) is None else int(head[key], 16)
            for name, key in (
                ("number", "number"),
                ("timestamp", "timestamp"),
                ("base_fee_per_gas", "baseFeePerGas"),
                ("excess_blob_gas", "excessBlobGas"),
            )
        }

    def receipt_statuses(self, hashes: Sequence[Hash]) -> List[Optional[int]]:
        """Return the receipt status of each transaction, if it has one."""
        statuses: List[Optional[int]] = []
        for tx_hash in hashes:
            receipt = self.eth.get_transaction_receipt(tx_hash)
            status = (receipt or {}).get("status")
            statuses.append(None if status is None else int(status, 16))
        return statuses

    def _build_from_pool(
        self, parent: Hash, attributes: PayloadAttributes
    ) -> GetPayloadResponse:
        """Build on `parent` with the Engine API's payload building."""
        fcu_version = self.fork.engine_forkchoice_updated_version()
        get_version = self.fork.engine_get_payload_version()
        assert fcu_version and get_version
        response = self.engine.forkchoice_updated(
            ForkchoiceState(head_block_hash=parent),
            attributes,
            version=fcu_version,
        )
        if response.payload_id is None:
            raise RuntimeError(
                "no payload id: forkchoice update answered "
                f"{response.payload_status.status}"
            )
        time.sleep(1.0)
        return self.engine.get_payload(
            response.payload_id, version=get_version
        )

    def close(self) -> None:
        """Close the peers and stop the client."""
        try:
            try:
                if self.sender is not None:
                    self.sender.close()
            finally:
                if self.observer is not None:
                    self.observer.close()
        finally:
            self.client.stop()
