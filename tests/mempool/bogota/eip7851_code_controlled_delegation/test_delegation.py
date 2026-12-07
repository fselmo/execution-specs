"""
Tests of the public mempool rules of
[EIP-7851: Code-Controlled EOA Delegation](https://eips.ethereum.org/EIPS/eip-7851).
"""

import pytest
from execution_testing import (
    Address,
    AdvanceHead,
    Alloc,
    Conditional,
    Environment,
    Expect,
    MempoolTestFiller,
    Op,
    Submit,
    Transaction,
    TransactionException,
)
from execution_testing.specs.mempool import HEAD_BLOCK_TIME

from ..builders import (
    CALL_GAS,
    approve,
    both_admitted,
    frame_tx,
    refused_beside_control,
)
from .spec import MempoolRule, ref_spec_7851

REFERENCE_SPEC_GIT_PATH = ref_spec_7851.git_path
REFERENCE_SPEC_VERSION = ref_spec_7851.version

pytestmark = pytest.mark.valid_from("Bogota")

ECDSA_ENABLED = b"\xef\x01\x00"
ECDSA_DISABLED = b"\xef\x01\x01"

WALLET = Conditional(
    condition=Op.CALLDATASIZE,
    if_true=Conditional(
        condition=Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)),
        if_true=Op.STOP,
        if_false=Op.REVERT(0, 0),
    ),
    if_false=Op.STOP,
)
"""
Delegate code that succeeds when called without data, and delegates the
account to the address in its calldata when called with some.
"""

REGULAR_HELPER = Conditional(
    condition=Op.CALLDATASIZE,
    if_true=Op.REVERT(0, 0),
    if_false=Op.STOP,
)
"""The same code without the instruction."""


def redelegation(
    pre: Alloc, account: Address, delegate: Address
) -> Transaction:
    """Return a transaction that has `account` delegate to `delegate`."""
    return Transaction(
        sender=pre.fund_eoa(),
        to=account,
        data=bytes(delegate).rjust(32, b"\0"),
        gas_limit=200_000,
    )


def relies_on(pre: Alloc, helper: Address) -> Transaction:
    """
    Return a transaction whose verify code approves only while a call to
    `helper` succeeds.
    """
    verify_code = Conditional(
        condition=Op.STATICCALL(gas=CALL_GAS, address=helper),
        if_true=approve(),
        if_false=Op.REVERT(0, 0),
    )
    return frame_tx(pre, code=verify_code)


def test_sender_disables_ecdsa(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
) -> None:
    """
    Drop a pending ECDSA-signed transaction once its sender holds an
    ECDSA-disabled delegation, and reject a new one.

    The sender's nonce does not move: another account calls it, and its
    delegate code disables the key.
    """
    wallet = pre.deploy_contract(code=WALLET)
    sender = pre.fund_eoa(delegation=wallet)
    recipient = pre.fund_eoa(amount=1)
    signed_before = Transaction(
        sender=sender, to=recipient, value=1, gas_limit=100_000
    )
    signed_after = Transaction(
        sender=sender,
        nonce=signed_before.nonce,
        to=recipient,
        value=2,
        gas_limit=100_000,
        error=TransactionException.SENDER_NOT_EOA,
    )
    control = frame_tx(pre)
    late_control = frame_tx(pre)
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[signed_before, control]),
            Expect(pending=[signed_before, control]),
            AdvanceHead(
                timestamp=head_timestamp + HEAD_BLOCK_TIME,
                txs=[redelegation(pre, sender, wallet)],
            ),
            Expect(pending=[control], not_pending=[signed_before]),
            Submit(txs=[signed_after, late_control]),
            Expect(pending=[late_control], not_pending=[signed_after]),
        ],
        rules=[MempoolRule.ECDSA_DISABLED_SENDER],
    )


@pytest.mark.parametrize(
    "prefix",
    [
        pytest.param(ECDSA_ENABLED, id="ecdsa_enabled"),
        pytest.param(ECDSA_DISABLED, id="ecdsa_disabled"),
    ],
)
def test_helper_with_delegation_is_refused(
    mempool_test: MempoolTestFiller, pre: Alloc, prefix: bytes
) -> None:
    """
    Refuse validation that calls an account holding a delegation, with
    either prefix; admit the same validation against regular code.
    """
    wallet = pre.deploy_contract(code=WALLET)
    helper = pre.deploy_contract(code=prefix + bytes(wallet))
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=relies_on(pre, helper),
        control=relies_on(pre, pre.deploy_contract(code=REGULAR_HELPER)),
        rule=MempoolRule.MUTABLE_CODE,
    )


def test_regular_code_with_the_instruction_is_admitted(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Admit validation that calls regular code containing
    `SETSELFDELEGATE`: the instruction halts there, so the code cannot
    change.
    """
    both_admitted(
        mempool_test,
        pre,
        subject=relies_on(pre, pre.deploy_contract(code=WALLET)),
        control=relies_on(pre, pre.deploy_contract(code=REGULAR_HELPER)),
        rule=MempoolRule.MUTABLE_CODE,
    )


@pytest.mark.parametrize("count", [2, 10, 50])
def test_helper_changes_delegate(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
    count: int,
) -> None:
    """
    Drop every transaction whose validation calls a delegated account
    once that account delegates to code that reverts.

    `count` senders call one delegated account. A block then has it
    change its delegate, and all of them are invalid at once. A
    transaction that calls regular code stays pending. Whether a node
    admits the senders in the first place is not expected here,
    `test_helper_with_delegation_is_refused` is the test of that: after
    the block none may be left, however many there were.
    """
    reverting = pre.deploy_contract(code=Op.REVERT(0, 0))
    helper = pre.fund_eoa(delegation=pre.deploy_contract(code=WALLET))
    dependents = [relies_on(pre, helper) for _ in range(count)]
    assert len({tx.sender for tx in dependents}) == count
    bystander = relies_on(pre, pre.deploy_contract(code=REGULAR_HELPER))
    control = frame_tx(pre)
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[*dependents, bystander, control]),
            Expect(pending=[bystander, control]),
            AdvanceHead(
                timestamp=head_timestamp + HEAD_BLOCK_TIME,
                txs=[redelegation(pre, helper, reverting)],
            ),
            Expect(pending=[bystander, control], not_pending=dependents),
        ],
        rules=[MempoolRule.MUTABLE_CODE],
    )
