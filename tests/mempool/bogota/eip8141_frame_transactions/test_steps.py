"""
Tests of the public mempool rules of
[EIP-8141: Frame Transaction](https://eips.ethereum.org/EIPS/eip-8141)
that need more than one transaction, or a head that moves.

Each test is a list of steps. A transaction expected to be absent is
always checked beside a control expected to be pending, so a consumer
that watches a live node can tell a refusal from not being able to see.
"""

import pytest
from execution_testing import (
    Address,
    AdvanceHead,
    Alloc,
    Conditional,
    Environment,
    Expect,
    Frame,
    FrameMode,
    MempoolTestFiller,
    Op,
    Submit,
)
from execution_testing.forks.forks.eips.bogota.eip_8141 import (
    EXPIRY_VERIFIER_ADDRESS,
)
from execution_testing.specs.mempool import HEAD_BLOCK_TIME

from ..builders import (
    HARMLESS,
    MAX_FEE,
    approve,
    frame_tx,
    paymaster,
    refused_beside_control,
)
from .spec import MempoolRule, ref_spec_8141

REFERENCE_SPEC_GIT_PATH = ref_spec_8141.git_path
REFERENCE_SPEC_VERSION = ref_spec_8141.version

pytestmark = pytest.mark.valid_from("Bogota")

DEADLINE_AFTER_HEAD = 7_200
"""
Seconds from the head to a deadline under test: more than a live run
lasts, for clients that measure a deadline against their clock.
"""


def test_refused_beside_its_control(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Refuse a transaction whose verify code reads `TIMESTAMP`, and admit
    the same transaction without the read.
    """
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=frame_tx(pre, code=Op.POP(Op.TIMESTAMP) + approve()),
        control=frame_tx(pre, code=HARMLESS + approve()),
        rule=MempoolRule.BANNED_OPCODE,
    )


def test_second_transaction_on_a_paymaster(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Refuse a second transaction on a non-canonical paymaster that already
    backs a pending one; admit the same transaction on its own paymaster.
    """
    shared = paymaster(pre)
    first = frame_tx(pre, payer=shared, verify_gas=30_000)
    second = frame_tx(pre, payer=shared, verify_gas=30_000)
    control = frame_tx(pre, payer=paymaster(pre), verify_gas=30_000)
    mempool_test(
        pre=pre,
        steps=[
            Submit(txs=[first]),
            Expect(pending=[first]),
            Submit(txs=[second, control]),
            Expect(pending=[first, control], not_pending=[second]),
        ],
        rules=[MempoolRule.PAYMASTER_LIMIT],
    )


@pytest.mark.parametrize("count", [2, 10, 50, 100])
def test_sponsor_backs_what_its_balance_covers(
    mempool_test: MempoolTestFiller, pre: Alloc, count: int
) -> None:
    """
    Hold no more transactions on one code-less sponsor than its balance
    covers: `count` senders share a sponsor funded for half of them.
    """
    covered = count // 2
    sponsor = pre.fund_eoa(MAX_FEE * covered + MAX_FEE // 2)
    dependents = [
        frame_tx(pre, eoa=True, payer=sponsor, verify_gas=30_000)
        for _ in range(count)
    ]
    control = frame_tx(
        pre,
        eoa=True,
        payer=pre.fund_eoa(MAX_FEE + MAX_FEE // 2),
        verify_gas=30_000,
    )
    mempool_test(
        pre=pre,
        steps=[
            Submit(txs=[*dependents, control]),
            Expect(pending=[control], at_most=[(covered, dependents)]),
        ],
        rules=[MempoolRule.PAYER_EXPOSURE],
    )


def test_expired_transaction_is_dropped(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
) -> None:
    """
    Hold a transaction with a deadline while the head is before it, drop
    it once the head is past it, and keep a transaction without one.
    """
    deadline = head_timestamp + DEADLINE_AFTER_HEAD
    expiry = Frame(
        mode=FrameMode.VERIFY,
        flags=0,
        target=Address(EXPIRY_VERIFIER_ADDRESS),
        gas_limit=30_000,
        state_gas_limit=0,
        data=deadline.to_bytes(8, "big"),
    )
    expiring = frame_tx(pre, before=[expiry])
    control = frame_tx(pre)
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[expiring, control]),
            Expect(pending=[expiring, control]),
            # A new head alone drops nothing.
            AdvanceHead(timestamp=head_timestamp + HEAD_BLOCK_TIME),
            Expect(pending=[expiring, control]),
            AdvanceHead(timestamp=deadline + 1),
            Expect(pending=[control], not_pending=[expiring]),
        ],
        rules=[MempoolRule.EXPIRED],
    )


WATCHING_CODE = Conditional(
    condition=Op.CALLDATASIZE,
    if_true=Op.SSTORE(0, 0) + Op.STOP,
    if_false=Conditional(
        condition=Op.EQ(Op.SLOAD(0), 1),
        if_true=approve(),
        if_false=Op.REVERT(0, 0),
    ),
)
"""
An account that approves while its storage slot 0 holds 1, and clears
the slot when anyone calls it with data.
"""


@pytest.mark.parametrize(
    "touched", [True, False], ids=["touched", "untouched"]
)
def test_revalidation_on_new_head(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
    touched: bool,
) -> None:
    """
    Evict a transaction once a block clears the storage slot its
    validation reads; keep it when the block clears another account's.
    """
    watching = frame_tx(pre, code=WATCHING_CODE, storage={0: 1})
    other = pre.deploy_contract(code=WATCHING_CODE, storage={0: 1})
    assert isinstance(watching.sender, Address)
    poke = frame_tx(
        pre,
        sender_target=watching.sender if touched else other,
        sender_data=b"\x01",
    )
    bystander = frame_tx(pre)
    last = (
        Expect(pending=[bystander], not_pending=[watching])
        if touched
        else Expect(pending=[bystander, watching])
    )
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[watching, bystander]),
            Expect(pending=[watching, bystander]),
            AdvanceHead(
                timestamp=head_timestamp + HEAD_BLOCK_TIME, txs=[poke]
            ),
            last,
        ],
        rules=[MempoolRule.REVALIDATION],
    )
