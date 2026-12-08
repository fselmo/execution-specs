"""Ethereum mempool admission test spec definition and filler."""

from collections import Counter
from dataclasses import dataclass
from pprint import pprint
from typing import (
    Any,
    Callable,
    ClassVar,
    Dict,
    Generator,
    List,
    Mapping,
    Sequence,
    Tuple,
    Type,
)

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    model_validator,
)

from execution_testing.client_clis import LazyAlloc, TransitionTool
from execution_testing.exceptions.exceptions.base import to_pipe_str
from execution_testing.execution import LabeledExecuteFormat
from execution_testing.fixtures import FixtureFormat, LabeledFixtureFormat
from execution_testing.fixtures.common import FixtureBlobSchedule
from execution_testing.fixtures.mempool import (
    FixtureAdvanceHead,
    FixtureExpect,
    FixtureHead,
    FixtureNextBlock,
    FixturePendingLimit,
    FixtureStep,
    MempoolFixture,
)
from execution_testing.fixtures.state import FixtureConfig
from execution_testing.forks import Fork, TransitionFork
from execution_testing.test_types import Alloc, Environment, Transaction
from execution_testing.test_types.chain_config_types import ChainConfigDefaults

from .base import BaseTest, FillResult
from .debugging import print_traces
from .helpers import verify_transactions

HEAD_BLOCK_TIME = 12
"""Seconds between a head and the block after it."""


class _Step(BaseModel):
    """A step of a mempool test; transactions are compared by identity."""

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")


class Submit(_Step):
    """Hand transactions to the pool, in order."""

    txs: List[Transaction]


class AdvanceHead(_Step):
    """Make a block stamped `timestamp`, holding `txs`, the new head."""

    timestamp: int
    txs: List[Transaction] = Field(default_factory=list)


class Expect(_Step):
    """
    State what the pool holds now.

    `not_pending` needs a `pending` control beside it: a consumer that
    watches a live node can show an absence only next to a presence.
    `at_most` bounds how many of a group may be pending when the rules
    do not say which.
    """

    pending: List[Transaction] = Field(default_factory=list)
    not_pending: List[Transaction] = Field(default_factory=list)
    at_most: List[tuple[int, List[Transaction]]] = Field(default_factory=list)


@dataclass(frozen=True)
class StaticRules:
    """
    A rule set as the fill knows it: the IDs of all its rules, those a
    transaction's fields decide with no state and no execution, and a
    judge of them.
    """

    rules: frozenset[str]
    """IDs of every rule of the rule set, which a test may name."""
    decided: frozenset[str]
    """IDs of the rules `judge` decides."""
    judge: Callable[[Transaction], Mapping[str, bool]]
    """
    Return whether a signed transaction breaks each rule in `decided`.
    The fill fails on an answer for any other set of rules, so a rule
    cannot drop out of the judge unseen.
    """


BY_RULES = "rules"
BY_SPECIFICATION = "execution-specification"
BY_AUTHOR = "author"


class MempoolTest(BaseTest):
    """
    Filler type that tests whether a client admits a single transaction to
    an empty mempool and broadcasts it, or what its pool holds after a
    list of steps.
    """

    env: Environment = Field(default_factory=Environment)
    """Environment of the next block, which the head is derived from."""
    pre: Alloc
    tx: Transaction | None = None
    """
    Transaction under test. Its `error` is the exception the execution
    specification raises for it in the next block, if any.
    """
    broadcast: bool | None = None
    steps: List[Submit | AdvanceHead | Expect] | None = None
    """
    In place of `tx` and `broadcast`: submissions, new heads and what
    the pool is expected to hold after them.
    """
    rules: List[str] = Field(default_factory=list)
    """
    IDs of the admission rules the test exercises. For a transaction that
    only the mempool refuses, the rules it breaks.
    """
    mempool_ruleset: str | None = None
    """
    Versioned name of the admission rule set the expectation assumes,
    taken from the `mempool_ruleset` pytest fixture unless given.
    """
    mempool_static_rules: StaticRules | None = None
    """
    The rules of the rule set that the fill checks every expectation
    against, taken from the `mempool_static_rules` pytest fixture unless
    given.
    """
    _sources: Counter[str] = PrivateAttr(default_factory=Counter)
    """How many expectations each source checked."""
    chain_id: int = Field(
        default_factory=lambda: ChainConfigDefaults.chain_id,
        validate_default=True,
    )

    supported_fixture_formats: ClassVar[
        Sequence[FixtureFormat | LabeledFixtureFormat]
    ] = [MempoolFixture]
    supported_execute_formats: ClassVar[Sequence[LabeledExecuteFormat]] = []

    @classmethod
    def genesis_pre_allocation(
        cls,
        *,
        fork: Fork | TransitionFork,
        fixture_format: FixtureFormat | LabeledFixtureFormat,
    ) -> Mapping:
        """Return the accounts the fork allocates at genesis."""
        del fixture_format
        return fork.transitions_from().pre_allocation()

    @model_validator(mode="after")
    def _one_shape(self) -> "MempoolTest":
        """Take one transaction and its outcome, or steps, never both."""
        single = self.tx is not None and self.broadcast is not None
        if self.steps is None and not single:
            raise ValueError("give `tx` and `broadcast`, or `steps`")
        if self.steps is not None and (
            self.tx is not None or self.broadcast is not None
        ):
            raise ValueError("`steps` replaces `tx` and `broadcast`")
        return self

    def _by_static_rules(self, tx: Any, pending: bool) -> str:
        """
        Check what is expected of the signed `tx` against the rules its
        fields decide, and return what checked the expectation.

        A transaction expected pending breaks none of them. One expected
        absent breaks only rules the test names, and at least one when
        the test names no other kind of rule.
        """
        static = self.mempool_static_rules
        assert static is not None
        verdict = static.judge(tx)
        assert static.decided <= static.rules, (
            f"the static rules decide {sorted(static.decided - static.rules)}"
            ", which the rule set does not have"
        )
        assert isinstance(verdict, Mapping) and (
            set(verdict) == static.decided
        ), (
            f"the static rules decide {sorted(static.decided)}, and their "
            f"judge answered {verdict!r}"
        )
        assert all(
            type(is_broken) is bool for is_broken in verdict.values()
        ), f"the judge of the static rules answers True or False: {verdict!r}"
        broken = {rule for rule, is_broken in verdict.items() if is_broken}
        if pending:
            assert not broken, (
                f"a transaction expected pending breaks {sorted(broken)}"
            )
            return BY_AUTHOR
        assert broken <= set(self.rules), (
            "a transaction expected absent breaks "
            f"{sorted(broken - set(self.rules))}, which the test does not "
            "name"
        )
        if set(self.rules) <= static.decided:
            assert broken, (
                "a transaction expected absent breaks none of the rules "
                "the test names, and its fields decide all of them"
            )
        return BY_RULES if broken else BY_AUTHOR

    def info(self) -> Dict[str, Any]:
        """Return the informative fields of the fixture's `_info`."""
        info: Dict[str, Any] = {
            "expectationSources": dict(sorted(self._sources.items())),
            "rules": self.rules,
        }
        if self.tx is not None and self.tx.error is not None:
            info["exception"] = to_pipe_str(self.tx.error)
        return info

    def head(self, fork: Fork, env: Environment) -> FixtureHead:
        """
        Return a head whose next block has the values of `env`.

        The head uses exactly its target gas and blob gas, so the base fee
        and the excess blob gas carry over to the next block unchanged.
        """
        assert int(env.number) > 0, "the next block cannot be genesis"
        assert int(env.timestamp) >= HEAD_BLOCK_TIME
        gas_used = int(env.gas_limit) // fork.base_fee_elasticity_multiplier()
        base_fee_per_gas = None
        if env.base_fee_per_gas is not None:
            base_fee_per_gas = int(env.base_fee_per_gas)
            next_base_fee = fork.base_fee_per_gas_calculator()(
                parent_base_fee_per_gas=base_fee_per_gas,
                parent_gas_used=gas_used,
                parent_gas_limit=int(env.gas_limit),
            )
            assert next_base_fee == base_fee_per_gas
        excess_blob_gas = None
        blob_gas_used = None
        if env.excess_blob_gas is not None:
            assert base_fee_per_gas is not None
            excess_blob_gas = int(env.excess_blob_gas)
            blob_gas_used = (
                fork.target_blobs_per_block() * fork.blob_gas_per_blob()
            )
            next_excess_blob_gas = fork.excess_blob_gas_calculator()(
                parent_excess_blob_gas=excess_blob_gas,
                parent_blob_gas_used=blob_gas_used,
                parent_base_fee_per_gas=base_fee_per_gas,
            )
            assert next_excess_blob_gas == excess_blob_gas
        return FixtureHead(
            number=int(env.number) - 1,
            timestamp=int(env.timestamp) - HEAD_BLOCK_TIME,
            gas_limit=env.gas_limit,
            gas_used=gas_used,
            base_fee_per_gas=base_fee_per_gas,
            excess_blob_gas=excess_blob_gas,
            blob_gas_used=blob_gas_used,
        )

    def _signed(self, tx: Transaction, fork: Fork, env: Environment) -> Any:
        """Return `tx` with its gas limit set and signed."""
        return tx.with_gas_limit(
            max_gas_limit=env.gas_limit,
            transaction_gas_limit_cap=fork.transaction_gas_limit_cap(),
            state_gas_reservoir_enabled=fork.state_gas_reservoir_enabled(),
            transaction_total_gas_limit_cap=(
                fork.transaction_total_gas_limit_cap()
            ),
        ).with_signature_and_sender(keep_secret_key=True)

    def _check_against_spec(
        self,
        t8n: TransitionTool,
        tx: Any,
        fork: Fork,
        env: Environment,
        pre_alloc: Alloc | LazyAlloc,
    ) -> None:
        """
        Run `tx` alone in the block `env` describes, on the state
        `pre_alloc`: the execution specification must raise its `error`,
        and accept it when there is none.
        """
        transition_tool_output = t8n.evaluate(
            transition_tool_data=TransitionTool.TransitionToolData(
                alloc=pre_alloc,
                txs=[tx],
                env=env,
                fork=fork,
                chain_id=self.chain_id,
                reward=0,
                blob_schedule=fork.blob_schedule(),
                state_test=True,
            ),
        )
        try:
            verify_transactions(
                txs=[tx],
                result=transition_tool_output.result,
                transition_tool_exceptions_reliable=t8n.exception_mapper.reliable,
            )
        except Exception as e:
            print_traces(t8n.get_traces())
            pprint(transition_tool_output.result)
            raise e

    def _rejected(
        self,
        t8n: TransitionTool,
        tx: Any,
        fork: Fork,
        env: Environment,
        alloc: Alloc | LazyAlloc,
    ) -> bool:
        """
        Return whether the execution specification rejects `tx`, alone
        in the block `env` describes, on the state `alloc`.
        """
        output = t8n.evaluate(
            transition_tool_data=TransitionTool.TransitionToolData(
                alloc=alloc,
                txs=[tx],
                env=env,
                fork=fork,
                chain_id=self.chain_id,
                reward=0,
                blob_schedule=fork.blob_schedule(),
                state_test=True,
            ),
        )
        return bool(output.result.rejected_transactions)

    def _mine(
        self,
        t8n: TransitionTool,
        txs: List[Any],
        fork: Fork,
        env: Environment,
        alloc: Alloc | LazyAlloc,
    ) -> Tuple[Alloc | LazyAlloc, Environment]:
        """
        Run the block `env` describes, holding `txs`, on the state
        `alloc`. Return the state it leaves and the environment of the
        block after it, as the block's gas and blob gas make it.
        """
        output = t8n.evaluate(
            transition_tool_data=TransitionTool.TransitionToolData(
                alloc=alloc,
                txs=txs,
                # A block needs a parent hash to name; any will do.
                env=env.copy(block_hashes={int(env.number) - 1: 1}),
                fork=fork,
                chain_id=self.chain_id,
                reward=0,
                blob_schedule=fork.blob_schedule(),
                state_test=False,
            ),
        )
        result = output.result
        assert not result.rejected_transactions, (
            "a transaction of a new head's block is itself invalid"
        )
        assert all(
            receipt.status is None or int(receipt.status) == 1
            for receipt in result.receipts
        ), "a transaction of a new head's block does not succeed"
        assert output.alloc is not None
        base_fee = None
        if env.base_fee_per_gas is not None:
            base_fee = fork.base_fee_per_gas_calculator()(
                parent_base_fee_per_gas=int(env.base_fee_per_gas),
                parent_gas_used=int(result.gas_used),
                parent_gas_limit=int(env.gas_limit),
            )
        excess_blob_gas = None
        if env.excess_blob_gas is not None:
            assert env.base_fee_per_gas is not None
            excess_blob_gas = fork.excess_blob_gas_calculator()(
                parent_excess_blob_gas=int(env.excess_blob_gas),
                parent_blob_gas_used=int(result.blob_gas_used or 0),
                parent_base_fee_per_gas=int(env.base_fee_per_gas),
            )
        return output.alloc, env.copy(
            number=int(env.number) + 1,
            timestamp=int(env.timestamp) + HEAD_BLOCK_TIME,
            base_fee_per_gas=base_fee,
            excess_blob_gas=excess_blob_gas,
        )

    def _fixture_steps(
        self,
        t8n: TransitionTool,
        fork: Fork,
        env: Environment,
        pre_alloc: Alloc,
    ) -> List[FixtureStep]:
        """Check the steps and return them as the fixture holds them."""
        assert self.steps, "a test with steps has at least one"
        assert not env.withdrawals, (
            "a new head's block carries no withdrawals: the fixture has no "
            "place for them"
        )
        assert self.rules, "a test with steps names the rules it exercises"
        signed: Dict[int, Any] = {}
        hashes: set[Any] = set()
        pooled: set[int] = set()
        mined_ids: set[int] = set()
        heads = 0
        events = 0
        """Submissions and heads so far: what can change the pool."""
        expected: Dict[int, Tuple[bool, int]] = {}
        """Whether each transaction was last expected pending, and when."""
        head_timestamp = int(env.timestamp) - HEAD_BLOCK_TIME
        state: Alloc | LazyAlloc = pre_alloc
        """The state the last head left."""
        after = env
        """The block after the last head, which a pool validates against."""

        def sign(tx: Transaction) -> Any:
            signed[id(tx)] = self._signed(tx, fork, env)
            assert signed[id(tx)].hash not in hashes, (
                "a transaction is submitted once: clients remember the "
                "hashes they have seen"
            )
            hashes.add(signed[id(tx)].hash)
            return signed[id(tx)]

        def in_pool(tx: Transaction) -> Any:
            assert id(tx) in pooled, (
                "an expectation names a transaction no earlier step "
                "submitted to the pool"
            )
            return signed[id(tx)]

        steps: List[FixtureStep] = []
        for step in self.steps:
            if not isinstance(step, Expect):
                events += 1
            if isinstance(step, Submit):
                assert step.txs, "a submission holds a transaction"
                for tx in step.txs:
                    assert id(tx) not in signed, (
                        "a transaction is submitted once: clients remember "
                        "the hashes they have seen"
                    )
                    self._check_against_spec(t8n, sign(tx), fork, after, state)
                    pooled.add(id(tx))
                steps.append(
                    FixtureStep(
                        submit=[signed[id(tx)].rlp() for tx in step.txs]
                    )
                )
            elif isinstance(step, AdvanceHead):
                assert step.timestamp > head_timestamp, (
                    "a new head is stamped after the head before it"
                )
                for tx in step.txs:
                    if id(tx) not in signed:
                        # A transaction the pool never saw: it arrives
                        # in the block.
                        sign(tx)
                    assert id(tx) not in mined_ids, (
                        "a transaction is in one block"
                    )
                    mined_ids.add(id(tx))
                heads += 1
                head_timestamp = step.timestamp
                state, after = self._mine(
                    t8n,
                    [signed[id(tx)] for tx in step.txs],
                    fork,
                    after.copy(timestamp=step.timestamp),
                    state,
                )
                steps.append(
                    FixtureStep(
                        advance_head=FixtureAdvanceHead(
                            timestamp=step.timestamp,
                            transactions=[
                                signed[id(tx)].rlp() for tx in step.txs
                            ],
                            fee_recipient=env.fee_recipient,
                            next_block=FixtureNextBlock(
                                number=after.number,
                                timestamp=after.timestamp,
                                base_fee_per_gas=after.base_fee_per_gas,
                                excess_blob_gas=after.excess_blob_gas,
                            ),
                        )
                    )
                )
            else:
                bounded = [tx for _, group in step.at_most for tx in group]
                assert step.pending or step.not_pending or bounded, (
                    "an expectation names a transaction"
                )
                assert step.pending or not (step.not_pending or bounded), (
                    "an absence needs a pending control in the same step"
                )
                absent = {id(tx) for tx in [*step.not_pending, *bounded]}
                for tx in step.pending:
                    source = self._by_static_rules(in_pool(tx), pending=True)
                    self._sources[BY_SPECIFICATION if heads else source] += 1
                for tx in bounded:
                    # Any of a bounded group may be the ones held.
                    source = self._by_static_rules(in_pool(tx), pending=True)
                    self._sources[source] += 1
                for tx in step.not_pending:
                    source = BY_SPECIFICATION
                    if not heads and tx.error is None:
                        # Valid when it was submitted, and no head since.
                        source = self._by_static_rules(
                            in_pool(tx), pending=False
                        )
                    self._sources[source] += 1
                for tx in step.pending:
                    assert id(tx) not in absent, (
                        "a transaction is expected pending or absent, not both"
                    )
                    assert id(tx) not in mined_ids, (
                        "a transaction a block took is no longer pending"
                    )
                    assert tx.error is None, (
                        "a transaction expected pending must be valid"
                    )
                for tx, now in [
                    *((tx, True) for tx in step.pending),
                    *((tx, False) for tx in step.not_pending),
                ]:
                    was, then = expected.get(id(tx), (now, events))
                    assert was == now or then != events, (
                        "a transaction is expected pending and then absent, "
                        "or the reverse, with no submission or head between"
                    )
                    expected[id(tx)] = (now, events)
                for count, group in step.at_most:
                    assert 1 <= count < len(group), (
                        "a limit is at least one and below the size of its "
                        "group, or it bounds nothing; a group of which none "
                        "may be pending is `not_pending`"
                    )
                    for tx in group:
                        assert id(tx) not in mined_ids, (
                            "a limit names no transaction a block took"
                        )
                        assert tx.error is None, (
                            "a transaction a limit names must be valid"
                        )
                for tx in [*step.not_pending, *bounded]:
                    in_pool(tx)
                if heads:
                    # After a new head, the execution specification says
                    # what the next block could still include.
                    for tx in step.pending:
                        assert not self._rejected(
                            t8n, in_pool(tx), fork, after, state
                        ), (
                            "a transaction expected pending is invalid after "
                            "the new head"
                        )
                    for tx in step.not_pending:
                        if id(tx) in mined_ids:
                            continue
                        assert self._rejected(
                            t8n, in_pool(tx), fork, after, state
                        ), (
                            "a transaction expected gone is still valid after "
                            "the new head"
                        )
                steps.append(
                    FixtureStep(
                        expect=FixtureExpect(
                            pending=[in_pool(tx).hash for tx in step.pending],
                            not_pending=[
                                in_pool(tx).hash for tx in step.not_pending
                            ],
                            limits=[
                                FixturePendingLimit(
                                    transactions=[
                                        in_pool(tx).hash for tx in group
                                    ],
                                    max_pending=count,
                                )
                                for count, group in step.at_most
                            ],
                        )
                    )
                )
        assert isinstance(self.steps[-1], Expect), (
            "the last step states what the pool holds"
        )
        return steps

    def make_mempool_test_fixture(self, t8n: TransitionTool) -> FillResult:
        """Create a fixture from the mempool test definition."""
        assert self.mempool_ruleset, "no `mempool_ruleset` fixture is defined"
        assert self.mempool_static_rules is not None, (
            "no `mempool_static_rules` fixture is defined"
        )
        unknown = set(self.rules) - self.mempool_static_rules.rules
        assert not unknown, (
            f"the test names {sorted(unknown)}, which the rule set "
            f"{self.mempool_ruleset} does not have"
        )
        self._sources.clear()
        if self.tx is not None:
            if self.broadcast:
                assert self.tx.error is None, (
                    "a broadcast transaction must be valid for the next block"
                )
            else:
                assert self.tx.error is not None or self.rules, (
                    "a valid transaction that is not broadcast must name the "
                    "rules it breaks"
                )
        fork = self.fork.fork_at(
            block_number=self.env.number, timestamp=self.env.timestamp
        )
        env = self.env.set_fork_requirements(fork)
        env.check_fork_fields(fork)
        pre_alloc = self.genesis_alloc(
            self.pre, fork=self.fork, fixture_format=MempoolFixture
        )
        transaction = None
        steps = None
        if self.tx is not None:
            tx = self._signed(self.tx, fork, env)
            self._check_against_spec(t8n, tx, fork, env, pre_alloc)
            source = BY_SPECIFICATION
            if tx.error is None:
                source = self._by_static_rules(
                    tx, pending=bool(self.broadcast)
                )
            self._sources[source] += 1
            transaction = tx.rlp()
        else:
            steps = self._fixture_steps(t8n, fork, env, pre_alloc)

        fixture = MempoolFixture(
            network=fork,
            config=FixtureConfig(
                blob_schedule=FixtureBlobSchedule.from_blob_schedule(
                    fork.blob_schedule()
                ),
                chain_id=self.chain_id,
            ),
            head=self.head(fork, env),
            next_block=FixtureNextBlock(
                number=env.number,
                timestamp=env.timestamp,
                base_fee_per_gas=env.base_fee_per_gas,
                excess_blob_gas=env.excess_blob_gas,
            ),
            pre=pre_alloc,
            transaction=transaction,
            broadcast=self.broadcast,
            steps=steps,
            mempool_ruleset=self.mempool_ruleset,
            info={"mempool": self.info()},
        )
        return FillResult(
            fixture=fixture,
            gas_optimization=None,
            benchmark_gas_used=None,
            benchmark_opcode_count=None,
        )

    def generate(
        self,
        t8n: TransitionTool,
        fixture_format: FixtureFormat | LabeledFixtureFormat,
    ) -> FillResult:
        """Generate the MempoolTest fixture."""
        if fixture_format == MempoolFixture:
            return self.make_mempool_test_fixture(t8n)
        raise Exception(f"Unknown fixture format: {fixture_format}")


MempoolTestSpec = Callable[[str], Generator[MempoolTest, None, None]]
MempoolTestFiller = Type[MempoolTest]
