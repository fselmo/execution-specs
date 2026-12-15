"""
`SELFDESTRUCT` of an account created in the same frame transaction, under
[EIP-8141: Frame Transaction](https://eips.ethereum.org/EIPS/eip-8141).

[EIP-6780](https://eips.ethereum.org/EIPS/eip-6780) deletes an account
that self-destructs in the transaction that created it, and
[EIP-8246](https://eips.ethereum.org/EIPS/eip-8246) leaves the deleted
account its balance. A frame transaction is one transaction, so the frame
that destroys the account need not be the frame that created it, and the
deletion happens once, after the last frame and the gas settlement. It
follows the destroying frame: a frame that fails, or that its atomic batch
unrolls, deletes nothing.
"""

from typing import Dict, List, NamedTuple

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    BalAccountExpectation,
    BalBalanceChange,
    BalCodeChange,
    BalNonceChange,
    BalStorageChange,
    BalStorageSlot,
    BlockAccessListExpectation,
    Bytecode,
    Conditional,
    Environment,
    Fork,
    Frame,
    FrameOutcome,
    Hash,
    Initcode,
    Op,
    StateTestFiller,
    Transaction,
    TransactionLog,
    compute_create2_address,
)

from tests.amsterdam.eip7708_eth_transfer_logs.spec import transfer_log

from .helpers import BASE_FEE, CURRENT_FRAME_INDEX, fee_budget
from .spec import Spec, ref_spec_8141

REFERENCE_SPEC_GIT_PATH = ref_spec_8141.git_path
REFERENCE_SPEC_VERSION = ref_spec_8141.version

pytestmark = pytest.mark.valid_from("Bogota")

BODY_GAS = dict(gas_limit=500_000, state_gas_limit=1_000_000, pin_gas=False)
"""Budgets of a frame after the approval; its gas is not under test."""

HELD = 3
"""Wei the account holds before it is created, or receives afterward."""

SLOT_WRITTEN = 0x01
"""Slot the account's initcode writes."""

SLOT_WITNESS = 0x01
"""Slot in which a later frame records what it reads."""

INITCODE_WRITE = Op.SSTORE(
    SLOT_WRITTEN, 1, original_value=0, current_value=0, new_value=1
)
"""The write, which a deleted account loses with its code and nonce."""

ENDINGS = {
    FrameOutcome.SUCCESS: Op.STOP,
    FrameOutcome.REVERT: Op.REVERT(0, 0),
    FrameOutcome.HALT: Op.INVALID,
}
"""How the destroying frame ends, after the account self-destructed."""

FAILED_CALL_ENDINGS = {
    FrameOutcome.SUCCESS: Op.INVALID,
    FrameOutcome.REVERT: Op.STOP,
    FrameOutcome.HALT: Op.STOP,
}
"""
How the destroying frame ends if a call it makes fails: with a status
that its expected ending does not have.
"""


def account_code(beneficiary: Address | Bytecode) -> Bytecode:
    """
    Return the code of the account under test: it self-destructs when
    called with calldata, and otherwise only accepts the call's value.
    """
    return Conditional(
        condition=Op.CALLDATASIZE,
        if_true=Op.SELFDESTRUCT(beneficiary),
        if_false=Op.STOP,
    )


class Creation(NamedTuple):
    """An account that a frame creates through the factory."""

    factory: Address
    account: Address
    data: bytes
    """Frame data that has the factory create the account."""
    state_gas: int
    """State gas of the creation."""

    def frame(self, mode: int) -> Frame:
        """Return a frame that creates the account."""
        return Frame(
            mode=mode,
            target=self.factory,
            data=self.data,
            state_gas_used=self.state_gas,
            **BODY_GAS,
        )


def account_creation(
    pre: Alloc, fork: Fork, code: Bytecode, *, funded: int = 0
) -> Creation:
    """
    Return the creation of an account with `code`, at an address no
    other test creates. An account `funded` beforehand already exists.
    """
    factory = fork.deterministic_factory_contract_address()
    assert factory is not None
    salt = Hash(pre.fund_eoa(amount=0), left_padding=True)
    initcode = Initcode(deploy_code=code, initcode_prefix=INITCODE_WRITE)
    account = compute_create2_address(factory, salt, initcode)
    if funded:
        pre.fund_address(account, funded)
    state_gas = (
        Op.CREATE2.with_metadata(account_new=not funded)
        + INITCODE_WRITE
        + Op.RETURN(code_deposit_size=len(code))
    ).state_cost(fork)
    return Creation(factory, account, bytes(salt) + bytes(initcode), state_gas)


def destroyer_code(
    creation: Creation, creates: bool, ending: FrameOutcome
) -> Bytecode:
    """
    Return code that has the account self-destruct, after creating it
    from its own calldata when `creates`, and then ends as `ending`.
    """
    failed = FAILED_CALL_ENDINGS[ending]
    code: Bytecode = Conditional(
        condition=Op.CALL(address=creation.account, args_size=1),
        if_true=ENDINGS[ending],
        if_false=failed,
    )
    if creates:
        code = Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE) + Conditional(
            condition=Op.CALL(
                address=creation.factory, args_size=Op.CALLDATASIZE
            ),
            if_true=code,
            if_false=failed,
        )
    return code


def spent_all_gas_witness(frames_back: int) -> Bytecode:
    """
    Return code recording whether the frame `frames_back` before the
    current one spent its whole execution budget, as a halt does and a
    revert does not: two if it did, and one otherwise.
    """
    index = Op.SUB(CURRENT_FRAME_INDEX, frames_back)
    return Op.SSTORE(
        SLOT_WITNESS,
        Op.ADD(
            1,
            Op.EQ(
                Op.FRAMEPARAM(index, Spec.FRAMEPARAM_EXECUTION_GAS_USED),
                Op.FRAMEPARAM(index, Spec.FRAMEPARAM_EXECUTION_GAS_LIMIT),
            ),
        ),
    )


@pytest.mark.parametrize(
    "approved_first",
    [False, True],
    ids=["before_approval", "after_approval"],
)
@pytest.mark.parametrize("balance", ["zero", "kept", "received_after"])
@pytest.mark.parametrize(
    "ending,batch",
    [
        pytest.param(FrameOutcome.SUCCESS, None, id="succeeds"),
        pytest.param(FrameOutcome.REVERT, None, id="reverts"),
        pytest.param(FrameOutcome.HALT, None, id="halts"),
        pytest.param(
            FrameOutcome.SUCCESS, FrameOutcome.SUCCESS, id="batch_succeeds"
        ),
        pytest.param(
            FrameOutcome.SUCCESS, FrameOutcome.REVERT, id="batch_unrolled"
        ),
        pytest.param(
            FrameOutcome.REVERT, FrameOutcome.SKIPPED, id="reverts_in_batch"
        ),
        pytest.param(
            FrameOutcome.HALT, FrameOutcome.SKIPPED, id="halts_in_batch"
        ),
    ],
)
@pytest.mark.parametrize(
    "created_in_destroying_frame",
    [True, False],
    ids=["created_in_same_frame", "created_in_earlier_frame"],
)
def test_created_account_self_destructs(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    created_in_destroying_frame: bool,
    ending: FrameOutcome,
    batch: FrameOutcome | None,
    balance: str,
    approved_first: bool,
) -> None:
    """
    Create an account in a frame transaction and have it self-destruct,
    in the creating frame or in a later one.

    The account is deleted, keeping only its balance, when the destroying
    frame succeeds and no atomic batch unrolls it. Otherwise the
    `SELFDESTRUCT` is undone with the frame: an account created in an
    earlier frame keeps its code, and one created in the failed frame was
    never created. Frames before the payment approval run in `DEFAULT`
    mode, and frames after it in `SENDER` mode.
    """
    sender = pre.fund_eoa()
    other = pre.fund_eoa(amount=1)
    beneficiary: Address | Bytecode
    if balance == "zero":
        beneficiary, funded, received = other, 0, 0
    elif balance == "kept":
        # Naming itself, the account keeps what it held before its
        # creation.
        beneficiary, funded, received = Op.ADDRESS, HELD, 0
    elif balance == "received_after":
        beneficiary, funded, received = other, 0, HELD
    else:
        raise ValueError(balance)
    code = account_code(beneficiary)
    creation = account_creation(pre, fork, code, funded=funded)
    account = creation.account
    destroyer = pre.deploy_contract(
        destroyer_code(creation, created_in_destroying_frame, ending)
    )

    mode = Spec.MODE_SENDER if approved_first else Spec.MODE_DEFAULT
    unrolled = batch is FrameOutcome.REVERT
    # If EIP-6780 comes to apply per frame (EIPs PR 12898), only an
    # account created in the destroying frame is deleted: add
    # `and created_in_destroying_frame` here. One created in an earlier
    # frame then keeps its code, and one deleted at the end of a frame
    # can be created again by a later frame.
    deleted = ending is FrameOutcome.SUCCESS and not unrolled
    created = deleted or not created_in_destroying_frame
    body: List[Frame] = []
    if not created_in_destroying_frame:
        body.append(creation.frame(mode))
    body.append(
        Frame(
            mode=mode,
            target=destroyer,
            data=creation.data,
            flags=(
                Spec.APPROVE_NONE if batch is None else Spec.ATOMIC_BATCH_FLAG
            ),
            outcome=FrameOutcome.UNROLLED if unrolled else ending,
            # A frame that fails or is unrolled reports no state gas.
            state_gas_used=(
                creation.state_gas
                if created_in_destroying_frame and deleted
                else None
            ),
            # The account holds nothing, or names itself.
            logs=[],
            **BODY_GAS,
        )
    )
    destroying_frame = body[-1]
    if batch is not None:
        # The frame that ends the batch: it does nothing, or reverts.
        terminator = pre.deploy_contract(
            Op.REVERT(0, 0) if unrolled else Op.STOP
        )
        body.append(
            Frame(mode=mode, target=terminator, outcome=batch, **BODY_GAS)
        )

    frames = [Frame.verify(), *body] if approved_first else [*body]
    if not approved_first:
        frames.append(Frame.verify())
    if received:
        # Until the transaction ends, a destroyed account keeps its code.
        frames.append(
            Frame.sender(
                target=account,
                value=received,
                state_gas_used=Op.CALL(
                    value_transfer=True, account_new=not created
                ).state_cost(fork),
                logs=[transfer_log(sender, account, received)],
                **BODY_GAS,
            )
        )

    frames_back = len(frames) - frames.index(destroying_frame)
    witness_code = spent_all_gas_witness(frames_back)
    witness = pre.deploy_contract(witness_code)
    frames.append(
        Frame.sender(
            target=witness,
            state_gas_used=witness_code.state_cost(fork),
            **BODY_GAS,
        )
    )

    held = funded + received
    expected: Account | None
    if created and not deleted:
        expected = Account(
            code=code, nonce=1, balance=held, storage={SLOT_WRITTEN: 1}
        )
        nonce_changes = [BalNonceChange(block_access_index=1, post_nonce=1)]
        code_changes = [BalCodeChange(block_access_index=1, new_code=code)]
        storage_changes = [
            BalStorageSlot(
                slot=SLOT_WRITTEN,
                slot_changes=[
                    BalStorageChange(block_access_index=1, post_value=1)
                ],
            )
        ]
    else:
        expected = (
            Account(code=b"", nonce=0, balance=held, storage={})
            if held
            else Account.NONEXISTENT
        )
        # A deleted account's creation leaves no trace, only its access.
        nonce_changes = []
        code_changes = []
        storage_changes = []

    state_test(
        pre=pre,
        tx=Transaction(sender=sender, frames=frames).resolve_frames(
            fork, pin_total_gas=False
        ),
        post={
            account: expected,
            sender: Account(nonce=1),
            witness: Account(
                storage={SLOT_WITNESS: 2 if ending is FrameOutcome.HALT else 1}
            ),
        },
        expected_block_access_list=BlockAccessListExpectation(
            account_expectations={
                # A frame that fails still records the beneficiary that
                # its `SELFDESTRUCT` accessed.
                other: (
                    BalAccountExpectation.empty()
                    if beneficiary is other
                    else None
                ),
                account: BalAccountExpectation(
                    nonce_changes=nonce_changes,
                    code_changes=code_changes,
                    balance_changes=(
                        [
                            BalBalanceChange(
                                block_access_index=1, post_balance=received
                            )
                        ]
                        if received
                        else []
                    ),
                    storage_changes=storage_changes,
                ),
            }
        ),
    )


@pytest.mark.parametrize(
    "later",
    [
        "frame_reverts",
        "frame_halts",
        "frame_halts_at_entry",
        "frame_value_unpaid",
        "frame_state_gas_short",
        "frame_delegate_access_short",
        "batch_unrolled",
        "batch_frame_skipped",
    ],
)
def test_later_failure_keeps_the_deletion(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    later: str,
) -> None:
    """
    Create an account and have it self-destruct in frames that succeed,
    then fail a later frame in each way a frame fails, or unroll a later
    atomic batch.

    The deletion follows the frame that scheduled it, so nothing that
    fails afterward undoes it.
    """
    sender_funds = 10**18
    sender = pre.fund_eoa(amount=sender_funds)
    other = pre.fund_eoa(amount=1)
    creation = account_creation(pre, fork, account_code(other))
    destroyer = pre.deploy_contract(
        destroyer_code(creation, False, FrameOutcome.SUCCESS)
    )
    stops = pre.deploy_contract(Op.STOP)
    succeeding = [
        Frame.verify(),
        creation.frame(Spec.MODE_SENDER),
        Frame.sender(target=destroyer, logs=[], **BODY_GAS),
    ]
    # Priced by its code, so that a halt in its place is not a revert.
    revert_code = ENDINGS[FrameOutcome.REVERT]
    reverts = dict(
        target=pre.deploy_contract(revert_code),
        code=revert_code,
        outcome=FrameOutcome.REVERT,
    )
    failing: List[Frame]
    if later == "frame_reverts":
        failing = [Frame.sender(**reverts)]
    elif later == "frame_halts":
        failing = [
            Frame.sender(
                target=pre.deploy_contract(ENDINGS[FrameOutcome.HALT]),
                outcome=FrameOutcome.HALT,
                **(BODY_GAS | {"pin_gas": True}),
            )
        ]
    elif later == "frame_halts_at_entry":
        # One unit short of the charge to enter its target.
        failing = [
            Frame.sender(
                target=stops, gas_limit_delta=-1, outcome=FrameOutcome.HALT
            )
        ]
    elif later == "frame_value_unpaid":
        unpaid = dict(target=stops, outcome=FrameOutcome.REVERT)
        max_cost = fee_budget(
            fork, sender, [*succeeding, Frame.sender(**unpaid, value=1)]
        ).max_cost
        # One wei more than the sender holds, having paid `max_cost`.
        failing = [Frame.sender(**unpaid, value=sender_funds - max_cost + 1)]
    elif later == "frame_state_gas_short":
        # One unit short of creating the account its value goes to.
        new_account = Op.CALL(value_transfer=True, account_new=True)
        failing = [
            Frame.sender(
                target=pre.fund_eoa(amount=0),
                value=1,
                state_gas_limit=new_account.state_cost(fork) - 1,
                state_gas_used=0,
                outcome=FrameOutcome.HALT,
            )
        ]
    elif later == "frame_delegate_access_short":
        # One unit short of the access to the code its target delegates
        # to.
        failing = [
            Frame.sender(
                target=pre.fund_eoa(amount=0, delegation=stops),
                delegated=True,
                gas_limit_delta=-1,
                outcome=FrameOutcome.HALT,
            )
        ]
    elif later == "batch_unrolled":
        failing = [
            Frame.sender(
                target=stops,
                flags=Spec.ATOMIC_BATCH_FLAG,
                outcome=FrameOutcome.UNROLLED,
                **BODY_GAS,
            ),
            Frame.sender(**reverts),
        ]
    elif later == "batch_frame_skipped":
        failing = [
            Frame.sender(**reverts, flags=Spec.ATOMIC_BATCH_FLAG),
            Frame.sender(
                target=stops, outcome=FrameOutcome.SKIPPED, **BODY_GAS
            ),
        ]
    else:
        raise ValueError(later)

    frames = [*succeeding, *failing]
    if later == "frame_value_unpaid":
        # Premise: the value leaves `max_cost` as it was computed.
        assert fee_budget(fork, sender, frames).max_cost == max_cost

    state_test(
        pre=pre,
        tx=Transaction(sender=sender, frames=frames).resolve_frames(
            fork, pin_total_gas=False
        ),
        post={
            creation.account: Account.NONEXISTENT,
            sender: Account(nonce=1),
        },
    )


@pytest.mark.parametrize(
    "beneficiary",
    [
        "other",
        "payer",
        pytest.param(
            "coinbase",
            marks=pytest.mark.execute(
                pytest.mark.skip(
                    reason="needs a fee recipient that holds nothing"
                )
            ),
        ),
    ],
)
def test_created_payer_self_destructs(
    state_test: StateTestFiller,
    pre: Alloc,
    fork: Fork,
    beneficiary: str,
) -> None:
    """
    Create an account in a frame transaction, have it approve payment,
    and have it self-destruct in a later frame.

    `APPROVE` has collected `max_cost` by then, so the `SELFDESTRUCT`
    moves only the rest of the payer's balance. The payer's refund
    arrives at settlement, after the last frame, and the deleted account
    keeps it: the payer ends as an account holding a balance alone,
    whoever the beneficiary is.
    """
    env = Environment(base_fee_per_gas=BASE_FEE)
    funding = 10**18
    sender = pre.fund_eoa()

    other = pre.fund_eoa(amount=1)
    beneficiaries: Dict[str, Address | Bytecode] = {
        "other": other,
        "payer": Op.ADDRESS,
        "coinbase": Op.COINBASE,
    }
    code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=Op.SELFDESTRUCT(beneficiaries[beneficiary]),
        if_false=Op.APPROVE(0, 0, Spec.APPROVE_PAYMENT),
    )
    creation = account_creation(pre, fork, code, funded=funding)
    payer = creation.account

    def destroying_frame(logs: List[TransactionLog]) -> Frame:
        return Frame.sender(
            target=payer,
            data=b"\x01",
            # The coinbase holds nothing before the transaction settles.
            state_gas_used=Op.SELFDESTRUCT(
                account_new=beneficiary == "coinbase"
            ).state_cost(fork),
            logs=logs,
            **BODY_GAS,
        )

    frames = [
        creation.frame(Spec.MODE_DEFAULT),
        Frame.verify(flags=Spec.APPROVE_EXECUTION),
        Frame.verify(flags=Spec.APPROVE_PAYMENT, target=payer, pin_gas=False),
    ]
    # A later frame reads what the `SELFDESTRUCT` left the payer, before
    # the refund arrives.
    witness_code = Op.SSTORE(SLOT_WITNESS, Op.ADD(1, Op.BALANCE(payer)))
    witness = pre.deploy_contract(witness_code)
    witness_frame = Frame.sender(
        target=witness,
        state_gas_used=witness_code.state_cost(fork),
        **BODY_GAS,
    )
    max_cost = fee_budget(
        fork, sender, [*frames, destroying_frame([]), witness_frame]
    ).max_cost
    swept = funding - max_cost

    post = {
        # Deleted and left with a balance: without one it would not exist.
        payer: Account(code=b"", nonce=0, storage={}),
        sender: Account(nonce=1),
        # Naming itself, the payer keeps what it would have moved.
        witness: Account(
            storage={
                SLOT_WITNESS: 1 + (swept if beneficiary == "payer" else 0)
            }
        ),
    }
    if beneficiary == "other":
        post[other] = Account(balance=1 + swept)
        frames.append(destroying_frame([transfer_log(payer, other, swept)]))
    elif beneficiary == "payer":
        frames.append(destroying_frame([]))
    elif beneficiary == "coinbase":
        # The transaction tips nothing.
        post[env.fee_recipient] = Account(balance=swept)
        frames.append(
            destroying_frame([transfer_log(payer, env.fee_recipient, swept)])
        )
    else:
        raise ValueError(beneficiary)
    frames.append(witness_frame)

    state_test(
        env=env,
        pre=pre,
        tx=Transaction(sender=sender, frames=frames).resolve_frames(
            fork, payer=payer, pin_total_gas=False
        ),
        post=post,
        # Only the payer's balance changes: its creation leaves no trace.
        expected_block_access_list=BlockAccessListExpectation(
            account_expectations={
                payer: BalAccountExpectation(
                    nonce_changes=[], code_changes=[], storage_changes=[]
                )
            }
        ),
    )
