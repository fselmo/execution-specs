"""
Broad-stroke end-to-end tests for
[EIP-8141: Frame Transaction](https://eips.ethereum.org/EIPS/eip-8141).

These tests cover the core flows of the frame transaction: default-code
validation and payment, contract senders approving via `APPROVE`,
third-party payers, atomic batches, transaction introspection, and the
basic invalid-transaction cases. Exhaustive edge-case coverage is left
for follow-up work.
"""

from typing import Callable, Tuple

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytecode,
    Bytes,
    Conditional,
    Fork,
    Frame,
    FrameOutcome,
    GasFee,
    Op,
    Opcode,
    StateTestFiller,
    Storage,
    Transaction,
    TransactionException,
)

from .spec import Spec, ref_spec_8141

REFERENCE_SPEC_GIT_PATH = ref_spec_8141.git_path
REFERENCE_SPEC_VERSION = ref_spec_8141.version

pytestmark = pytest.mark.valid_from("Bogota")

SLOT_EXECUTED = 0x01
"""Storage slot used by target contracts to record execution."""

SLOT_CALL_OUTCOME = 0x02
"""Storage slot used by target contracts to record a nested call's success."""


def test_contract_sender_approves(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
) -> None:
    """
    Send a frame transaction from a contract account whose code calls
    `APPROVE` to authorize execution and payment, then executes a
    `SENDER` frame calling another contract.
    """
    sender_code = Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT)
    sender = pre.deploy_contract(code=sender_code, balance=10**18)
    target_code = Op.SSTORE(SLOT_EXECUTED, 1) + Op.STOP
    target = pre.deploy_contract(code=target_code)

    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[
            Frame.verify(code=sender_code),
            Frame.sender(target=target, code=target_code),
        ],
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(nonce=2),
            target: Account(storage={SLOT_EXECUTED: 1}),
        },
    )


def test_eoa_paymaster(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
) -> None:
    """
    Sponsor a frame transaction's fees from a second EOA via the
    default code: the sender approves only execution, the payer
    approves only payment, and the sender's balance is untouched.
    """
    sender = pre.fund_eoa(amount=10**18)
    payer = pre.fund_eoa()
    target_code = Op.SSTORE(SLOT_EXECUTED, 1) + Op.STOP
    target = pre.deploy_contract(code=target_code)

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.proof(sender),
            Frame.proof(payer),
            Frame.verify(flags=Spec.APPROVE_EXECUTION),
            Frame.verify(flags=Spec.APPROVE_PAYMENT, target=payer),
            Frame.sender(
                target=target,
                code=target_code,
            ),
        ],
    ).resolve_frames(fork, payer=payer)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(nonce=1, balance_change=0),
            payer: Account(
                nonce_change=0,
                balance_change=-GasFee(
                    tx, gas=tx.frame_settlement(fork).payer_gas_used()
                ),
            ),
            target: Account(storage={SLOT_EXECUTED: 1}),
        },
    )


@pytest.mark.parametrize(
    "revert_position",
    [
        pytest.param("last", id="unrolls_executed_frames"),
        pytest.param("first", id="skips_remaining_frames"),
    ],
)
def test_atomic_batch_rollback(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    revert_position: str,
) -> None:
    """
    Roll back an atomic batch containing a reverting frame.

    When the batch terminator reverts, the state changes of the
    already executed batch frame are unrolled; its frame receipt
    retains the execution status and gas used, with empty logs. When
    the first batch frame reverts, the remaining batch frame is
    skipped with status `0x2` and no gas consumed. In both cases the
    storage write is discarded.
    """
    sender = pre.fund_eoa()
    target_code = Op.SSTORE(SLOT_EXECUTED, 1) + Op.LOG0(0, 0) + Op.STOP
    target = pre.deploy_contract(code=target_code)
    reverter_code = Op.REVERT(0, 0)
    reverter = pre.deploy_contract(code=reverter_code)

    if revert_position == "last":
        batch = [
            Frame.sender(
                flags=Spec.ATOMIC_BATCH_FLAG,
                target=target,
                code=target_code,
                outcome=FrameOutcome.UNROLLED,
            ),
            Frame.sender(
                target=reverter,
                code=reverter_code,
                outcome=FrameOutcome.REVERT,
            ),
        ]
    else:
        batch = [
            Frame.sender(
                flags=Spec.ATOMIC_BATCH_FLAG,
                target=reverter,
                code=reverter_code,
                outcome=FrameOutcome.REVERT,
            ),
            Frame.sender(target=target, outcome=FrameOutcome.SKIPPED),
        ]

    tx = Transaction(
        sender=sender,
        frames=[Frame.verify(), *batch],
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(nonce=1),
            target: Account(storage={SLOT_EXECUTED: 0}),
        },
    )


@pytest.mark.exception_test
def test_sender_frame_before_approval(
    state_test: StateTestFiller,
    pre: Alloc,
) -> None:
    """
    Reject a frame transaction whose `SENDER` frame runs before any
    frame has approved execution.
    """
    sender = pre.fund_eoa()
    target = pre.deploy_contract(code=Op.SSTORE(SLOT_EXECUTED, 1) + Op.STOP)

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.sender(target=target, gas_limit=200_000),
            Frame.verify(),
        ],
        error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION,
    )

    state_test(
        pre=pre,
        tx=tx,
        post={
            target: Account(storage={SLOT_EXECUTED: 0}),
        },
    )


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(FrameOutcome.REVERT, id="batch_reverts"),
        pytest.param(FrameOutcome.HALT, id="batch_halts"),
    ],
)
def test_skipped_sender_frame_before_approval(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    failure: FrameOutcome,
) -> None:
    """
    Accept a frame transaction whose `SENDER` frame before any approval
    is skipped, because the atomic batch it ends fails first: only a
    `SENDER` frame that executes needs execution approval.
    """
    sender = pre.fund_eoa()
    failing_code = Op.SSTORE(SLOT_EXECUTED, 1) + (
        Op.REVERT(0, 0) if failure is FrameOutcome.REVERT else Op.INVALID
    )
    failing = pre.deploy_contract(code=failing_code)
    skipped = pre.deploy_contract(code=Op.SSTORE(SLOT_EXECUTED, 1) + Op.STOP)

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.default(
                flags=Spec.ATOMIC_BATCH_FLAG,
                target=failing,
                code=failing_code,
                state_gas_limit=failing_code.state_cost(fork),
                outcome=failure,
            ),
            Frame.sender(target=skipped, outcome=FrameOutcome.SKIPPED),
            Frame.verify(),
        ],
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(nonce=1),
            failing: Account(storage={SLOT_EXECUTED: 0}),
            skipped: Account(storage={SLOT_EXECUTED: 0}),
        },
    )


@pytest.mark.exception_test
def test_verify_frame_reverts(
    state_test: StateTestFiller,
    pre: Alloc,
) -> None:
    """
    Reject a frame transaction with a reverting `VERIFY` frame: the
    sender contract allows no approval scope, so the default code
    reverts.
    """
    sender = pre.fund_eoa()
    reverter = pre.deploy_contract(code=Op.REVERT(0, 0))

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.verify(),
            Frame.verify(flags=Spec.APPROVE_NONE, target=reverter),
        ],
        error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION,
    )

    state_test(
        pre=pre,
        tx=tx,
        post={},
    )


@pytest.mark.parametrize(
    "frame_ending,approved",
    [
        pytest.param(
            Op.REVERT(0, 0),
            False,
            id="reverts",
            marks=pytest.mark.exception_test,
        ),
        pytest.param(Op.STOP, True, id="returns"),
        # EIP-8141 §Cross-frame interactions: "... and the approval
        # context (`payer`, `sender_approved`) are journaled alongside the
        # state changes that produced them." An exceptional halt discards
        # the frame's state changes as a revert does, so a client that
        # restores the approval context only on a revert keeps the payer
        # bound here.
        pytest.param(
            Op.INVALID,
            False,
            id="halts",
            marks=pytest.mark.exception_test,
        ),
    ],
)
def test_frame_revert_discards_the_approval_it_granted(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    frame_ending: Bytecode,
    approved: bool,
) -> None:
    """
    A frame that reverts or halts exceptionally discards the approval
    context it granted.

    `APPROVE` exits its own call context, so a frame cannot approve and
    then revert directly. A nested call back into the frame's target can:
    the inner call approves and returns, and the outer frame decides
    afterwards whether to revert, halt or return.

    The nonce increment and the `max_cost` collection that `APPROVE`
    performed roll back with the frame's state, so `payer` and
    `sender_approved` have to go with them. Keeping them does not merely
    leak an approval, it produces a free transaction: the payer stays
    bound, the transaction is valid, and fees settle against an account
    whose escrow was rolled back.

    The `returns` case is the control, and is what makes the other
    cases meaningful: the same nested `APPROVE`, with the outer invocation
    returning instead. It must be accepted with the payer bound, which
    pins that the approval really was granted from the nested call --
    otherwise the `reverts` and `halts` cases would be rejected for
    having never approved at all, and would pass against an
    implementation that keeps the approval.
    """
    # The frame's target must be `tx.sender` for the approval scopes, so
    # both invocations run the sender's code. Calldata distinguishes them:
    # the frame supplies some, the self-call supplies none.
    record = Op.SSTORE(SLOT_EXECUTED, 1)
    outer = record + Op.CALL(gas=Op.GAS, address=Op.ADDRESS) + frame_ending
    sender_code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=outer,
        # `APPROVE` exits this call context, returning control to `outer`.
        if_false=Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT),
    )
    sender = pre.deploy_contract(code=sender_code, balance=10**18)

    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[
            Frame.default(
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                target=sender,
                gas_limit=400_000,
                data=Bytes(b"\x01"),
                pin_gas=False,
                state_gas_used=record.state_cost(fork),
            ),
        ],
        # Discarding the approval leaves the only frame's transaction with
        # no payer, so it is rejected.
        error=(
            None
            if approved
            else TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
        ),
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(
                nonce=2 if approved else 1,
                storage={SLOT_EXECUTED: 1 if approved else 0},
            ),
        },
    )


@pytest.mark.parametrize(
    "middle_reverts,outer_approves",
    [
        pytest.param(
            True,
            False,
            id="middle_reverts",
            marks=pytest.mark.exception_test,
        ),
        pytest.param(False, False, id="middle_returns"),
        pytest.param(True, True, id="middle_reverts_outer_approves"),
    ],
)
def test_call_revert_above_approve_discards_the_approval(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    middle_reverts: bool,
    outer_approves: bool,
) -> None:
    """
    A call that reverts above an `APPROVE` discards the approval
    context it granted, even when the frame itself succeeds.

    The approval context is journaled with the state changes that
    produced it, and reverting a call restores it to the call's
    checkpoint, as reverting a frame or an atomic batch does. Here the
    frame's invocation calls a middle invocation, which calls an inner
    one that approves and returns; the middle one then reverts, rolling
    back the nonce increment and the `max_cost` collection, while the
    outer one returns.

    In the `middle_reverts` case no approval survives, so the
    transaction has no payer and is rejected. Keeping the approval
    would produce a free transaction. The `middle_returns` case is the
    control: the same nested `APPROVE` with the middle invocation
    returning is accepted with the payer bound. In the
    `middle_reverts_outer_approves` case the outer invocation approves
    again after the revert, which only succeeds if the context went back
    to unapproved, and the nonce advances once.
    """
    # The frame's target must be `tx.sender` for the approval scopes, so
    # every invocation runs the sender's code, picked by calldata: the
    # frame supplies two bytes, the middle call one, the inner call none.
    approve = Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT)
    record = Op.SSTORE(SLOT_EXECUTED, 1)
    outer = (
        record
        + Op.POP(
            Op.CALL(gas=Op.GAS, address=Op.ADDRESS, args_offset=0, args_size=1)
        )
        + (approve if outer_approves else Op.STOP)
    )
    middle = Op.POP(Op.CALL(gas=Op.GAS, address=Op.ADDRESS)) + (
        Op.REVERT(0, 0) if middle_reverts else Op.STOP
    )
    sender_code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=Conditional(
            condition=Op.EQ(Op.CALLDATASIZE, 2),
            if_true=outer,
            if_false=middle,
        ),
        # `APPROVE` exits this call context, returning control to `middle`.
        if_false=approve,
    )
    sender = pre.deploy_contract(code=sender_code, balance=10**18)

    approved = not middle_reverts or outer_approves
    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[
            Frame.default(
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                target=sender,
                gas_limit=400_000,
                data=Bytes(b"\x01\x01"),
                pin_gas=False,
                state_gas_used=record.state_cost(fork),
            ),
        ],
        error=(
            None
            if approved
            else TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
        ),
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(
                nonce=2 if approved else 1,
                storage={SLOT_EXECUTED: 1 if approved else 0},
            ),
        },
    )


@pytest.mark.parametrize(
    "approving_frame",
    [
        pytest.param(Frame.verify, id="verify_frame"),
        pytest.param(Frame.default, id="default_frame"),
    ],
)
@pytest.mark.parametrize(
    "static_call_writes",
    [
        pytest.param(False, id="approve"),
        pytest.param(
            True,
            id="sstore_then_approve",
            marks=pytest.mark.exception_test,
        ),
    ],
)
def test_approve_inside_staticcall(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    approving_frame: Callable[..., Frame],
    static_call_writes: bool,
) -> None:
    """
    An `APPROVE` issued inside a `STATICCALL` back into the frame's
    target counts: the approval's effects are exempt from the static
    restriction wherever the approval runs, not only at the top of a
    `VERIFY` frame.

    The `sstore_then_approve` case is the control: the same static
    call writing storage before approving halts, which pins that the
    approval really ran in a static context.
    """
    inner = Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT)
    if static_call_writes:
        inner = Op.SSTORE(SLOT_EXECUTED, 1) + inner
    # The frame succeeds only if the static self-call did, so a refused
    # or halted approval fails the frame and leaves no payer.
    outer = Conditional(
        condition=Op.STATICCALL(gas=Op.GAS, address=Op.ADDRESS),
        if_true=Op.STOP,
        if_false=Op.REVERT(0, 0),
    )
    # The frame supplies calldata, the static self-call supplies none.
    sender_code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=outer,
        if_false=inner,
    )
    sender = pre.deploy_contract(code=sender_code, balance=10**18)

    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[
            approving_frame(
                flags=Spec.APPROVE_EXECUTION_AND_PAYMENT,
                target=sender,
                gas_limit=400_000,
                data=Bytes(b"\x01"),
                pin_gas=False,
            ),
        ],
        error=(
            TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
            if static_call_writes
            else None
        ),
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        # The approval's nonce increment is the witness that it counted.
        post={sender: Account(nonce_change=0 if static_call_writes else 1)},
    )


@pytest.mark.parametrize(
    "approving_frame",
    [
        pytest.param(Frame.verify, id="verify_frame"),
        pytest.param(Frame.default, id="default_frame"),
        pytest.param(Frame.sender, id="sender_frame"),
    ],
)
@pytest.mark.parametrize(
    "static_call_writes",
    [
        pytest.param(False, id="approve"),
        pytest.param(
            True,
            id="sstore_then_approve",
            marks=pytest.mark.exception_test,
        ),
    ],
)
def test_approve_payment_inside_staticcall(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    approving_frame: Callable[..., Frame],
    static_call_writes: bool,
) -> None:
    """
    A payer approving payment inside a `STATICCALL` back into itself
    binds as the payer in every frame mode allowed to approve payment.

    The `sstore_then_approve` case is the control: the same static
    call writing storage before approving halts, which pins that the
    approval really ran in a static context.
    """
    sender = pre.fund_eoa()

    inner = Op.APPROVE(0, 0, Spec.APPROVE_PAYMENT)
    if static_call_writes:
        inner = Op.SSTORE(SLOT_EXECUTED, 1) + inner
    # The frame succeeds only if the static self-call did, so a refused
    # or halted approval fails the frame and leaves no payer.
    outer = Conditional(
        condition=Op.STATICCALL(gas=Op.GAS, address=Op.ADDRESS),
        if_true=Op.STOP,
        if_false=Op.REVERT(0, 0),
    )
    # The frame supplies calldata, the static self-call supplies none.
    payer_code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=outer,
        if_false=inner,
    )
    payer = pre.deploy_contract(code=payer_code, balance=10**18)

    tx = Transaction(
        sender=sender,
        frames=[
            # A `SENDER` frame needs execution approved before it runs.
            Frame.verify(flags=Spec.APPROVE_EXECUTION),
            approving_frame(
                flags=Spec.APPROVE_PAYMENT,
                target=payer,
                gas_limit=400_000,
                data=Bytes(b"\x01"),
                pin_gas=False,
            ),
        ],
        error=(
            TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
            if static_call_writes
            else None
        ),
    ).resolve_frames(fork, payer=payer)

    state_test(
        pre=pre,
        tx=tx,
        # Approving payment increments the sender's nonce.
        post={sender: Account(nonce_change=0 if static_call_writes else 1)},
    )


@pytest.mark.parametrize(
    "inner_attempts_approval",
    [
        pytest.param(True, id="refused_approval"),
        pytest.param(False, id="plain_return"),
    ],
)
def test_refused_approval_reverts_only_its_call_frame(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    inner_attempts_approval: bool,
) -> None:
    """
    A refused `APPROVE` reverts the call frame that issued it, not the
    whole frame: its caller observes a failed call and runs on to a
    successful frame, and the receipt keeps the refused call's gas
    consumed.

    The `plain_return` case is the control, replacing the inner
    `APPROVE` with a bare `STOP`, so that the recorded call outcome
    attributes to the refusal rather than to the nested call itself.
    """
    sender = pre.fund_eoa()

    # The frame carries no approval flags, so any scope it attempts to
    # approve lies outside its own and is refused. Targeting a
    # non-sender is not an option: a frame flagged to approve execution
    # must resolve to the sender to be statically valid. The inner code
    # runs via `DELEGATECALL`, which preserves `ADDRESS`, so the
    # refusal comes from the scope alone — and both executed paths stay
    # straight-line, so the receipt pins the frame's exact gas.
    inner_code = (
        Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION)
        if inner_attempts_approval
        else Op.STOP
    )
    inner = pre.deploy_contract(code=inner_code)
    target_code = Op.SSTORE(
        SLOT_CALL_OUTCOME,
        Op.DELEGATECALL(gas=Op.GAS, address=inner),
        new_value=0 if inner_attempts_approval else 1,
    ) + Op.SSTORE(SLOT_EXECUTED, 1)
    target = pre.deploy_contract(code=target_code)

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.verify(logs=[]),
            # The refused call's gas stays consumed: the frame reports
            # its target's cold entry access, the outer code, and the
            # inner code the revert cut short.
            Frame.default(
                target=target,
                code=target_code,
                execution_gas=target_code.execution_cost(fork)
                + inner_code.execution_cost(fork),
            ),
        ],
    ).resolve_frames(fork)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(nonce=1),
            target: Account(
                storage={
                    SLOT_CALL_OUTCOME: 0 if inner_attempts_approval else 1,
                    SLOT_EXECUTED: 1,
                }
            ),
        },
    )


REFUSED_RETURN_DATA_SIZE = 1024
"""Size of the return-data region a refused `APPROVE` expands memory to."""


@pytest.mark.parametrize(
    "call_opcode,scope,payer_set",
    [
        pytest.param(
            Op.CALL, Spec.APPROVE_PAYMENT, False, id="caller_not_target"
        ),
        pytest.param(
            Op.DELEGATECALL,
            Spec.ATOMIC_BATCH_FLAG,
            False,
            id="scope_beyond_mask",
        ),
        pytest.param(
            Op.DELEGATECALL,
            Spec.APPROVE_EXECUTION,
            False,
            id="scope_not_allowed",
        ),
        pytest.param(
            Op.DELEGATECALL, Spec.APPROVE_PAYMENT, True, id="payer_already_set"
        ),
    ],
)
def test_refused_approval_charges_memory_expansion(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    call_opcode: Op,
    scope: int,
    payer_set: bool,
) -> None:
    """
    A refused `APPROVE` still pays the memory expansion of its
    return-data region: the expansion is the instruction's gas cost,
    charged before any of the checks that refuse it.

    The frame allows only payment approval and its target can cover
    the transaction, so each case fails one check: `CALL` runs the
    inner code at its own address rather than the frame's target, and
    `DELEGATECALL` keeps the target's address but asks for a scope
    outside the approval mask, outside the frame's flags, or already
    granted.
    """
    sender = pre.fund_eoa()
    payer_code = Op.APPROVE(offset=0, size=0, scope=Spec.APPROVE_PAYMENT)
    payer = pre.deploy_contract(code=payer_code, balance=10**18)

    inner_code = Op.APPROVE(
        offset=0,
        size=REFUSED_RETURN_DATA_SIZE,
        scope=scope,
        new_memory_size=REFUSED_RETURN_DATA_SIZE,
    )
    inner = pre.deploy_contract(code=inner_code)
    target_code = Op.SSTORE(
        SLOT_CALL_OUTCOME,
        call_opcode(address=inner),
        new_value=0,
    ) + Op.SSTORE(SLOT_EXECUTED, 1)
    # Funded, so that a payment approval on the target's behalf would
    # not be refused for its balance.
    target = pre.deploy_contract(code=target_code, balance=10**18)

    refusing_frame = Frame.default(
        flags=Spec.APPROVE_PAYMENT,
        target=target,
        code=target_code,
        execution_gas=target_code.execution_cost(fork)
        + inner_code.execution_cost(fork),
    )
    payment_frame = Frame.verify(
        flags=Spec.APPROVE_PAYMENT, target=payer, code=payer_code
    )
    # Only the already-granted case runs with a payer set: in the
    # others the payer's approval comes after the refusal, leaving the
    # check under test as the only one that refuses.
    if payer_set:
        ordered_frames = [payment_frame, refusing_frame]
    else:
        ordered_frames = [refusing_frame, payment_frame]

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.verify(flags=Spec.APPROVE_EXECUTION, logs=[]),
            *ordered_frames,
        ],
    ).resolve_frames(fork, payer=payer)

    state_test(
        pre=pre,
        tx=tx,
        post={
            sender: Account(nonce=1),
            target: Account(
                balance_change=0,
                storage={SLOT_CALL_OUTCOME: 0, SLOT_EXECUTED: 1},
            ),
        },
    )


SLOT_ORIGIN = 0x03
SLOT_CALLER = 0x04
SLOT_ORIGIN_CODE_SIZE = 0x05

READ_ORIGIN = (
    Op.MSTORE(0, Op.ORIGIN)
    + Op.MSTORE(32, Op.CALLER)
    # One more than the size, so that an origin without code shows too.
    + Op.MSTORE(64, Op.ADD(1, Op.EXTCODESIZE(Op.ORIGIN)))
)
"""Code reading `ORIGIN`, `CALLER` and the origin's code size to memory."""

STORE_ORIGIN_READINGS = (
    Op.SSTORE(SLOT_ORIGIN, Op.MLOAD(0))
    + Op.SSTORE(SLOT_CALLER, Op.MLOAD(32))
    + Op.SSTORE(SLOT_ORIGIN_CODE_SIZE, Op.MLOAD(64))
)
"""Code storing what `READ_ORIGIN` read."""

CONTRACT_SENDER_CODE = Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT)
"""Code of a sender that approves whatever calls it."""


def frame_origin(mode: int, sender: Address) -> Tuple[Address, int]:
    """
    Return the `ORIGIN` of a frame of `mode` in a transaction of the
    contract `sender`, and the size of the code at that address.
    """
    if mode == Spec.MODE_SENDER:
        return sender, len(CONTRACT_SENDER_CODE)
    elif mode == Spec.MODE_DEFAULT:
        return Address(Spec.ENTRY_POINT), 0
    raise ValueError(mode)


ORIGIN_FRAME_MODES = [
    pytest.param(Spec.MODE_SENDER, id="sender_frame"),
    pytest.param(Spec.MODE_DEFAULT, id="default_frame"),
]


@pytest.mark.parametrize(
    "follows_the_other_caller",
    [False, True],
    ids=["after_the_approval", "after_a_frame_of_the_other_caller"],
)
@pytest.mark.parametrize("mode", ORIGIN_FRAME_MODES)
def test_origin_and_caller_of_a_contract_sender(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    mode: int,
    follows_the_other_caller: bool,
) -> None:
    """
    Read `ORIGIN` and `CALLER` in the frames of a transaction whose
    sender is a contract.

    Both are the frame's caller: the sender in a `SENDER` frame, so an
    origin that has code, and `ENTRY_POINT`, which has none, in a
    `DEFAULT` frame. Each frame has its own, whatever the caller of the
    frame before it was.
    """
    sender = pre.deploy_contract(code=CONTRACT_SENDER_CODE, balance=10**18)
    probe = pre.deploy_contract(code=READ_ORIGIN + STORE_ORIGIN_READINGS)
    origin, origin_code_size = frame_origin(mode, sender)

    frames = [Frame.verify(code=CONTRACT_SENDER_CODE)]
    if follows_the_other_caller:
        if mode == Spec.MODE_SENDER:
            other_mode = Spec.MODE_DEFAULT
        elif mode == Spec.MODE_DEFAULT:
            other_mode = Spec.MODE_SENDER
        else:
            raise ValueError(mode)
        frames.append(
            Frame(
                mode=other_mode,
                target=pre.deploy_contract(code=Op.STOP),
                code=Op.STOP,
            )
        )
    frames.append(
        Frame(
            mode=mode,
            target=probe,
            pin_gas=False,
            state_gas_used=STORE_ORIGIN_READINGS.state_cost(fork),
        )
    )

    state_test(
        pre=pre,
        tx=Transaction(sender=sender, nonce=1, frames=frames).resolve_frames(
            fork, pin_total_gas=False
        ),
        post={
            probe: Account(
                storage={
                    SLOT_ORIGIN: origin,
                    SLOT_CALLER: origin,
                    SLOT_ORIGIN_CODE_SIZE: origin_code_size + 1,
                }
            ),
        },
    )


def test_verify_frame_origin_after_a_sender_frame(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
) -> None:
    """
    Have a payer approve in a `VERIFY` frame that follows a `SENDER`
    frame, and only if `ORIGIN` and `CALLER` are both `ENTRY_POINT`: the
    sender that the frame before it had as origin does not carry over.
    """
    sender = pre.fund_eoa()
    body = pre.deploy_contract(code=Op.SSTORE(SLOT_EXECUTED, 1))
    called_by_entry_point = Op.AND(
        Op.EQ(Op.ORIGIN, Spec.ENTRY_POINT), Op.EQ(Op.CALLER, Spec.ENTRY_POINT)
    )
    # A scope of zero approves nothing, which invalidates the transaction.
    payer_code = Op.APPROVE(
        0, 0, Op.MUL(Spec.APPROVE_PAYMENT, called_by_entry_point)
    )
    payer = pre.deploy_contract(code=payer_code, balance=10**18)

    tx = Transaction(
        sender=sender,
        frames=[
            Frame.verify(flags=Spec.APPROVE_EXECUTION),
            Frame.sender(target=body, code=Op.SSTORE(SLOT_EXECUTED, 1)),
            Frame.verify(
                flags=Spec.APPROVE_PAYMENT, target=payer, code=payer_code
            ),
        ],
    ).resolve_frames(fork, payer=payer)

    state_test(
        pre=pre,
        tx=tx,
        post={
            body: Account(storage={SLOT_EXECUTED: 1}),
            sender: Account(nonce=1),
        },
    )


@pytest.mark.with_all_call_opcodes
@pytest.mark.parametrize("mode", ORIGIN_FRAME_MODES)
def test_origin_of_a_contract_sender_in_a_nested_call(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    mode: int,
    call_opcode: Opcode,
) -> None:
    """
    Read `ORIGIN` and `CALLER` one call below the frames of a transaction
    whose sender is a contract: `ORIGIN` is still the frame's caller,
    whichever instruction makes the call, while `CALLER` is whatever that
    instruction makes it.
    """
    sender = pre.deploy_contract(code=CONTRACT_SENDER_CODE, balance=10**18)
    reader = pre.deploy_contract(code=READ_ORIGIN + Op.RETURN(0, 96))
    # A failed call leaves the memory zeroed, which no expected word is.
    forwarder = pre.deploy_contract(
        code=Op.POP(call_opcode(address=reader, ret_offset=0, ret_size=96))
        + STORE_ORIGIN_READINGS
        + Op.STOP
    )
    origin, origin_code_size = frame_origin(mode, sender)
    if call_opcode == Op.DELEGATECALL:
        # The reader runs as the forwarder, with the forwarder's caller.
        caller = origin
    elif call_opcode in (Op.CALL, Op.CALLCODE, Op.STATICCALL):
        caller = forwarder
    else:
        raise ValueError(call_opcode)

    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[
            Frame.verify(code=CONTRACT_SENDER_CODE),
            Frame(
                mode=mode,
                target=forwarder,
                pin_gas=False,
                state_gas_used=STORE_ORIGIN_READINGS.state_cost(fork),
            ),
        ],
    ).resolve_frames(fork, pin_total_gas=False)

    state_test(
        pre=pre,
        tx=tx,
        post={
            forwarder: Account(
                storage={
                    SLOT_ORIGIN: origin,
                    SLOT_CALLER: caller,
                    SLOT_ORIGIN_CODE_SIZE: origin_code_size + 1,
                }
            ),
        },
    )


@pytest.mark.with_all_call_opcodes(
    # The nested call records what it sees in the sender's storage.
    selector=lambda call_opcode: call_opcode != Op.STATICCALL
)
def test_sender_frame_calls_the_sender_as_itself(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    call_opcode: Opcode,
) -> None:
    """
    Target a `SENDER` frame at the sender, a contract, and have it call
    itself: its code runs with `CALLER` and `ORIGIN` equal to `ADDRESS`,
    in the frame and in the nested call alike, so a check that a call
    comes from the account itself holds for any such frame.
    """
    storage = Storage()
    # A `VERIFY` frame calls without calldata, the frame with one byte,
    # and the sender itself with two.
    in_frame = (
        Op.SSTORE(
            storage.store_next(1, "caller"), Op.EQ(Op.CALLER, Op.ADDRESS)
        )
        + Op.SSTORE(
            storage.store_next(1, "origin"), Op.EQ(Op.ORIGIN, Op.ADDRESS)
        )
        + Op.SSTORE(
            storage.store_next(1, "nested call"),
            call_opcode(address=Op.ADDRESS, args_size=2),
        )
        + Op.STOP
    )
    in_call = (
        Op.SSTORE(
            storage.store_next(1, "nested caller"),
            Op.EQ(Op.CALLER, Op.ADDRESS),
        )
        + Op.SSTORE(
            storage.store_next(1, "nested origin"),
            Op.EQ(Op.ORIGIN, Op.ADDRESS),
        )
        + Op.STOP
    )
    sender_code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=Conditional(
            condition=Op.EQ(Op.CALLDATASIZE, 1),
            if_true=in_frame,
            if_false=in_call,
        ),
        if_false=CONTRACT_SENDER_CODE,
    )
    sender = pre.deploy_contract(code=sender_code, balance=10**18)

    tx = Transaction(
        sender=sender,
        nonce=1,
        frames=[
            Frame.verify(pin_gas=False),
            Frame.sender(
                data=b"\x01",
                gas_limit=500_000,
                state_gas_limit=1_000_000,
                pin_gas=False,
                state_gas_used=(in_frame + in_call).state_cost(fork),
            ),
        ],
    ).resolve_frames(fork, pin_total_gas=False)

    state_test(
        pre=pre,
        tx=tx,
        post={sender: Account(nonce=2, storage=storage)},
    )
