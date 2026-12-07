"""MempoolTest types."""

from typing import ClassVar, List

from pydantic import Field, model_validator

from execution_testing.base_types import (
    Address,
    Alloc,
    Bytes,
    CamelModel,
    Hash,
    ZeroPaddedHexNumber,
)
from execution_testing.forks import Fork, TransitionFork

from .base import BaseFixture
from .state import FixtureConfig


class FixtureHead(CamelModel):
    """Header fields of the chain head that the pool validates against."""

    number: ZeroPaddedHexNumber
    timestamp: ZeroPaddedHexNumber
    gas_limit: ZeroPaddedHexNumber
    gas_used: ZeroPaddedHexNumber
    base_fee_per_gas: ZeroPaddedHexNumber | None = None
    excess_blob_gas: ZeroPaddedHexNumber | None = None
    blob_gas_used: ZeroPaddedHexNumber | None = None


class FixtureNextBlock(CamelModel):
    """Values of the next block, derived from the head."""

    number: ZeroPaddedHexNumber
    timestamp: ZeroPaddedHexNumber
    base_fee_per_gas: ZeroPaddedHexNumber | None = None
    excess_blob_gas: ZeroPaddedHexNumber | None = None


class FixturePolicy(CamelModel):
    """Pool configuration the consumer applies."""

    min_tip: ZeroPaddedHexNumber = ZeroPaddedHexNumber(0)


class FixtureAdvanceHead(CamelModel):
    """A block the consumer makes the new head."""

    timestamp: ZeroPaddedHexNumber
    transactions: List[Bytes] = Field(default_factory=list)
    """
    The transactions of the block, in order; none for an empty block.
    Every one of them is valid in it and succeeds.
    """
    fee_recipient: Address
    """The fee recipient of the block."""
    next_block: FixtureNextBlock
    """The block after the new head, which the pool then validates against."""


class FixturePendingLimit(CamelModel):
    """A bound on how many of a set of transactions may be pending."""

    transactions: List[Hash]
    max_pending: ZeroPaddedHexNumber

    @model_validator(mode="after")
    def _bounds_something(self) -> "FixturePendingLimit":
        """Refuse a limit that allows none, or all, of its transactions."""
        if not 1 <= int(self.max_pending) < len(self.transactions):
            raise ValueError(
                "a limit is at least one and below the number of its "
                "transactions; none of them pending is `notPending`"
            )
        return self


class FixtureExpect(CamelModel):
    """
    What the pool holds after the steps before this one.

    A transaction in `not_pending` is absent only as far as the consumer
    can see, so the step must list in `pending` at least one transaction
    whose presence shows that the consumer could see.
    """

    pending: List[Hash] = Field(default_factory=list)
    not_pending: List[Hash] = Field(default_factory=list)
    limits: List[FixturePendingLimit] = Field(default_factory=list)

    @model_validator(mode="after")
    def _absence_beside_a_control(self) -> "FixtureExpect":
        """Refuse an absence with no pending transaction to vouch for it."""
        if not (self.pending or self.not_pending or self.limits):
            raise ValueError("an expectation names a transaction")
        if (self.not_pending or self.limits) and not self.pending:
            raise ValueError(
                "an absence needs a pending control in the same step"
            )
        return self


class FixtureStep(CamelModel):
    """One action of a test, performed in order. Exactly one field is set."""

    submit: List[Bytes] | None = None
    advance_head: FixtureAdvanceHead | None = None
    expect: FixtureExpect | None = None

    @model_validator(mode="after")
    def _one_action(self) -> "FixtureStep":
        """Refuse a step that is no action, or more than one."""
        given = [self.submit, self.advance_head, self.expect]
        if sum(action is not None for action in given) != 1:
            raise ValueError("a step is exactly one action")
        return self


class MempoolFixture(BaseFixture):
    """Fixture for a single MempoolTest."""

    format_name: ClassVar[str] = "mempool_test"
    description: ClassVar[str] = (
        "Tests whether a client admits a transaction to its mempool and "
        "broadcasts it."
    )

    network: Fork
    config: FixtureConfig
    head: FixtureHead
    next_block: FixtureNextBlock
    pre: Alloc
    transaction: Bytes | None = Field(None, alias="txbytes")
    policy: FixturePolicy = Field(default_factory=FixturePolicy)
    broadcast: bool | None = None
    steps: List[FixtureStep] | None = None
    """
    The actions of a test of several transactions or a moving head, in
    place of `txbytes` and `broadcast`.
    """
    mempool_ruleset: str

    @model_validator(mode="after")
    def _one_shape(self) -> "MempoolFixture":
        """
        Refuse a fixture a consumer could read two ways, or pass without
        having looked: it is one transaction and whether it is
        broadcast, or steps that end by saying what the pool holds.
        """
        single = self.transaction is not None and self.broadcast is not None
        if self.steps is None:
            if not single:
                raise ValueError("give `txbytes` and `broadcast`, or `steps`")
        elif self.transaction is not None or self.broadcast is not None:
            raise ValueError("`steps` replaces `txbytes` and `broadcast`")
        elif not self.steps or self.steps[-1].expect is None:
            raise ValueError("the last step states what the pool holds")
        return self

    def get_fork(self) -> Fork | TransitionFork | None:
        """Return the fork of the fixture."""
        return self.network
