"""
Tests of `SETSELFDELEGATE` and the ECDSA-disabled delegation of
[EIP-7851: Code-Controlled EOA Delegation](https://eips.ethereum.org/EIPS/eip-7851).
"""

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    AuthorizationTuple,
    Block,
    BlockchainTestFiller,
    Bytecode,
    Bytes,
    CodeGasMeasure,
    Conditional,
    Fork,
    Frame,
    Op,
    StateTestFiller,
    Storage,
    Transaction,
    compute_create_address,
)

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-7851.md"
REFERENCE_SPEC_VERSION = "51325b10abbaeec54e6e3516cab8a119419b7ca5"

pytestmark = pytest.mark.valid_from("Bogota")

ECDSA_ENABLED = b"\xef\x01\x00"
ECDSA_DISABLED = b"\xef\x01\x01"
SETSELFDELEGATE_GAS = 9_500
"""The instruction's gas cost in the EIP."""

WALLET = Op.SSTORE(1, Op.SETSELFDELEGATE(Op.CALLDATALOAD(0))) + Op.STOP
"""Delegate code that stores the result of the instruction in slot 1."""


PROBE = Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)) + Op.STOP
"""Code that only runs the instruction, so a failed call means it halted."""


def word(address: bytes) -> bytes:
    """Return `address` as a 32-byte calldata word."""
    return bytes(address).rjust(32, b"\0")


@pytest.mark.parametrize("high_bits", [b"", b"\xff" * 12])
def test_disables_ecdsa_and_defers_the_write(
    state_test: StateTestFiller, pre: Alloc, high_bits: bytes
) -> None:
    """
    Write `0xef0101 || delegate` when the transaction ends: a read of the
    account's code hash later in the same transaction sees the old
    indicator. Bits above the address in the stack item are ignored.
    """
    wallet = pre.deploy_contract(code=WALLET)
    new_delegate = pre.deploy_contract(code=Op.STOP)
    account = pre.fund_eoa(delegation=wallet)
    storage = Storage()
    caller = pre.deploy_contract(
        code=Op.MSTORE(0, Op.CALLDATALOAD(0))
        + Op.SSTORE(
            storage.store_next(1), Op.CALL(address=account, args_size=32)
        )
        + Op.SSTORE(
            storage.store_next(Bytes(ECDSA_ENABLED + wallet).keccak256()),
            Op.EXTCODEHASH(account),
        )
    )
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=caller,
        data=word(high_bits + new_delegate),
        gas_limit=500_000,
    )
    state_test(
        pre=pre,
        tx=tx,
        post={
            caller: Account(storage=storage),
            account: Account(
                code=ECDSA_DISABLED + new_delegate, storage={1: 1}
            ),
        },
    )


@pytest.mark.parametrize("high_bits", [b"", b"\xff" * 12])
def test_zero_address_changes_nothing(
    state_test: StateTestFiller, pre: Alloc, high_bits: bytes
) -> None:
    """
    Push `0` and leave the delegation alone for the zero address, whatever
    the bits above it in the stack item.
    """
    wallet = pre.deploy_contract(code=WALLET)
    start = Storage({1: 5})  # type: ignore[dict-item]
    account = pre.fund_eoa(delegation=wallet, storage=start)
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=account,
        data=word(high_bits + bytes(20)),
        gas_limit=200_000,
    )
    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(code=ECDSA_ENABLED + wallet, storage={1: 0}),
        },
    )


@pytest.mark.parametrize("delegate", ["a_contract", "zero_address"])
@pytest.mark.parametrize("call", [Op.CALL, Op.STATICCALL])
def test_halts_without_a_delegation_or_in_a_static_call(
    state_test: StateTestFiller, pre: Alloc, call: Op, delegate: str
) -> None:
    """
    Halt in regular code, where the account holds no delegation, and in a
    static call of a delegated account, also for the zero address.
    """
    probe = pre.deploy_contract(code=PROBE)
    target = probe if call == Op.CALL else pre.fund_eoa(delegation=probe)
    storage = Storage()
    caller = pre.deploy_contract(
        code=Op.MSTORE(0, Op.CALLDATALOAD(0))
        + Op.SSTORE(
            storage.store_next(0, "call fails"),
            call(gas=100_000, address=target, args_size=32),
        )
        + Op.SSTORE(storage.store_next(1, "reached"), 1)
    )
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=caller,
        data=word(
            pre.deploy_contract(code=Op.STOP)
            if delegate == "a_contract"
            else b""
        ),
        gas_limit=500_000,
    )
    state_test(
        pre=pre,
        tx=tx,
        post={
            caller: Account(storage=storage),
            target: Account(
                code=PROBE if call == Op.CALL else ECDSA_ENABLED + probe
            ),
        },
    )


def test_reverted_frame_drops_the_pending_delegation(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Keep the old delegation when the frame that ran the instruction
    reverts and the transaction goes on to succeed.
    """
    wallet = pre.deploy_contract(
        code=Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)) + Op.REVERT(0, 0)
    )
    account = pre.fund_eoa(delegation=wallet)
    storage = Storage()
    caller = pre.deploy_contract(
        code=Op.MSTORE(0, Op.CALLDATALOAD(0))
        + Op.SSTORE(
            storage.store_next(0, "call reverts"),
            Op.CALL(gas=100_000, address=account, args_size=32),
        )
        + Op.SSTORE(storage.store_next(1, "reached"), 1)
    )
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=caller,
        data=word(pre.deploy_contract(code=Op.STOP)),
        gas_limit=500_000,
    )
    state_test(
        pre=pre,
        tx=tx,
        post={
            caller: Account(storage=storage),
            account: Account(code=ECDSA_ENABLED + wallet),
        },
    )


def batching_wallet(call: Op) -> Bytecode:
    """
    Return delegate code that runs the instruction when called with one
    word, and otherwise runs the code at the address in its first word,
    through `call`, with the second word.
    """
    return Conditional(
        condition=Op.EQ(Op.CALLDATASIZE, 32),
        if_true=Op.SSTORE(1, Op.SETSELFDELEGATE(Op.CALLDATALOAD(0))),
        if_false=Op.MSTORE(0, Op.CALLDATALOAD(32))
        + Op.SSTORE(
            2,
            # Not all the gas: a halt burns what the call was given.
            call(gas=500_000, address=Op.CALLDATALOAD(0), args_size=32),
        )
        + Op.SSTORE(3, 1),
    )


@pytest.mark.parametrize("ecdsa", ["enabled", "disabled"])
@pytest.mark.parametrize(
    "reached",
    [
        "own_code",
        "the_delegate",
        "the_account",
        "other_code",
        "other_code_with_the_zero_address",
        "other_code_through_a_module",
    ],
)
@pytest.mark.parametrize("call", [Op.DELEGATECALL, Op.CALLCODE])
def test_only_the_delegated_code_runs_the_instruction(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    call: Op,
    reached: str,
    ecdsa: str,
) -> None:
    """
    Redelegate from the account's delegate code when the account runs it
    through `call`, at a copy, at the delegate or at the account itself;
    halt in other code it runs that way, directly or one call deeper and
    also for the zero address, whichever indicator the account holds.
    """
    wallet = pre.deploy_contract(code=batching_wallet(call))
    new_delegate = pre.deploy_contract(code=Op.STOP)
    account = pre.fund_eoa(delegation=wallet)
    redelegates = reached in ("own_code", "the_delegate", "the_account")
    argument = new_delegate
    if reached == "own_code":
        target = pre.deploy_contract(code=batching_wallet(call))
    elif reached == "the_delegate":
        target = wallet
    elif reached == "the_account":
        target = account
    elif reached == "other_code":
        target = pre.deploy_contract(code=PROBE)
    elif reached == "other_code_with_the_zero_address":
        target = pre.deploy_contract(code=PROBE)
        argument = Address(0)
    else:
        probe = pre.deploy_contract(code=PROBE)
        target = pre.deploy_contract(
            code=Op.MSTORE(0, Op.CALLDATALOAD(0))
            + Conditional(
                condition=call(gas=Op.GAS, address=probe, args_size=32),
                if_true=Op.STOP,
                if_false=Op.REVERT(0, 0),
            )
        )
    relayer = pre.fund_eoa()
    txs = []
    marker = ECDSA_ENABLED
    if ecdsa == "disabled":
        txs.append(
            Transaction(
                sender=relayer,
                to=account,
                data=word(wallet),
                gas_limit=2_000_000,
            )
        )
        marker = ECDSA_DISABLED
    txs.append(
        Transaction(
            sender=relayer,
            to=account,
            data=word(target) + word(argument),
            gas_limit=2_000_000,
        )
    )
    slot_1 = 1 if ecdsa == "disabled" or redelegates else 0
    if redelegates:
        after = Account(
            code=ECDSA_DISABLED + new_delegate,
            storage={1: slot_1, 2: 1, 3: 1},
        )
    else:
        after = Account(code=marker + wallet, storage={1: slot_1, 2: 0, 3: 1})
    blockchain_test(pre=pre, blocks=[Block(txs=txs)], post={account: after})


@pytest.mark.parametrize("reached", ["own_code", "other_code"])
def test_only_the_delegated_code_runs_it_in_a_frame_transaction(
    state_test: StateTestFiller, pre: Alloc, reached: str
) -> None:
    """
    Apply the same rule when a frame of a frame transaction calls the
    delegated account.
    """
    wallet = pre.deploy_contract(code=batching_wallet(Op.DELEGATECALL))
    new_delegate = pre.deploy_contract(code=Op.STOP)
    target = pre.deploy_contract(
        code=batching_wallet(Op.DELEGATECALL)
        if reached == "own_code"
        else PROBE
    )
    account = pre.fund_eoa(delegation=wallet)
    relayer = pre.fund_eoa()
    tx = Transaction(
        sender=relayer,
        frames=[
            Frame.proof(relayer),
            Frame.verify(gas_limit=60_000),
            Frame.sender(
                target=account,
                data=word(target) + word(new_delegate),
                gas_limit=1_500_000,
                state_gas_limit=500_000,
            ),
        ],
    )
    if reached == "own_code":
        after = Account(
            code=ECDSA_DISABLED + new_delegate, storage={1: 1, 2: 1, 3: 1}
        )
    else:
        after = Account(code=ECDSA_ENABLED + wallet, storage={2: 0, 3: 1})
    state_test(pre=pre, tx=tx, post={account: after})


@pytest.mark.parametrize("second", ["another_delegate", "zero_address"])
def test_the_last_pending_delegation_is_written(
    state_test: StateTestFiller, pre: Alloc, second: str
) -> None:
    """
    Replace a pending indicator when the instruction runs again in the
    same transaction, and leave it alone when the second address is zero.
    """
    wallet = pre.deploy_contract(
        code=Op.SSTORE(1, Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)))
        + Op.SSTORE(2, Op.SETSELFDELEGATE(Op.CALLDATALOAD(32)))
    )
    first = pre.deploy_contract(code=Op.STOP)
    account = pre.fund_eoa(delegation=wallet)
    if second == "another_delegate":
        other = pre.deploy_contract(code=Op.INVALID)
        data, written, pushed = word(first) + word(other), other, 1
    else:
        data, written, pushed = word(first) + word(b""), first, 0
    tx = Transaction(
        sender=pre.fund_eoa(), to=account, data=data, gas_limit=500_000
    )
    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(
                code=ECDSA_DISABLED + written, storage={1: 1, 2: pushed}
            ),
        },
    )


@pytest.mark.parametrize(
    "shape",
    [
        "cold_delegate",
        "warm_delegate",
        "current_delegate",
        "zero_address",
        "already_disabled",
        "second_in_the_transaction",
    ],
)
def test_gas_cost(
    blockchain_test: BlockchainTestFiller, pre: Alloc, fork: Fork, shape: str
) -> None:
    """
    Charge the instruction's fixed cost on every execution of it. Slot 2
    shows the shape was reached where the final code does not.
    """
    measured: Bytecode = CodeGasMeasure(
        code=Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)),
        overhead_cost=Op.CALLDATALOAD(0).gas_cost(fork),
        extra_stack_items=1,
        sstore_key=1,
    )
    earlier = pre.deploy_contract(code=Op.INVALID)
    reached = 0
    if shape == "warm_delegate":
        measured = Op.POP(Op.BALANCE(Op.CALLDATALOAD(0))) + measured
    elif shape == "second_in_the_transaction":
        measured = Op.SSTORE(2, Op.SETSELFDELEGATE(earlier)) + measured
        reached = 1
    wallet = pre.deploy_contract(code=measured)
    account = pre.fund_eoa(delegation=wallet)
    new_delegate = pre.deploy_contract(code=Op.STOP)
    relayer = pre.fund_eoa()
    txs = []
    if shape == "already_disabled":
        # Only the wallet the account is disabled to writes slot 2.
        disabled_to = pre.deploy_contract(code=Op.SSTORE(2, 1) + measured)
        reached = 1
        txs.append(
            Transaction(
                sender=relayer,
                to=account,
                data=word(disabled_to),
                gas_limit=500_000,
            )
        )
    argument = bytes(new_delegate)
    if shape == "zero_address":
        argument = b""
    elif shape == "current_delegate":
        argument = bytes(wallet)
    txs.append(
        Transaction(
            sender=relayer,
            to=account,
            data=word(argument),
            gas_limit=500_000,
        )
    )
    if shape == "zero_address":
        code = ECDSA_ENABLED + wallet
    else:
        code = ECDSA_DISABLED + argument
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=txs)],
        post={
            account: Account(
                code=code, storage={1: SETSELFDELEGATE_GAS, 2: reached}
            ),
        },
    )


@pytest.mark.parametrize("initcode", ["runs_the_instruction", "control"])
def test_halts_in_an_account_under_construction(
    state_test: StateTestFiller, pre: Alloc, fork: Fork, initcode: str
) -> None:
    """
    Halt in initcode: an account under construction has no delegation.
    The control spends more than the instruction is charged, so the
    creation does not fail for gas.
    """
    if initcode == "control":
        creation = sum(Op.POP(Op.EXTCODESIZE(0x1000 + i)) for i in range(4))
        creation += Op.STOP
        assert creation.gas_cost(fork) > SETSELFDELEGATE_GAS
    else:
        creation = Op.SETSELFDELEGATE(Op.ADDRESS) + Op.STOP
    factory = pre.deploy_contract(
        code=Op.MSTORE(0, Op.CALLDATALOAD(0))
        + Op.MSTORE(0, Op.CREATE(0, 0, len(creation)))
        + Op.RETURN(0, 32)
    )
    created = compute_create_address(address=factory, nonce=1)
    storage = Storage()
    caller = pre.deploy_contract(
        code=Op.MSTORE(0, Op.CALLDATALOAD(0))
        + Op.SSTORE(
            storage.store_next(1, "factory returns"),
            # Not all the gas: a halt burns what the creation was given.
            Op.CALL(
                gas=300_000,
                address=factory,
                args_size=32,
                ret_offset=32,
                ret_size=32,
            ),
        )
        + Op.SSTORE(
            storage.store_next(
                created if initcode == "control" else 0, "created"
            ),
            Op.MLOAD(32),
        )
    )
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=caller,
        data=bytes(creation).ljust(32, b"\0"),
        gas_limit=1_000_000,
    )
    state_test(pre=pre, tx=tx, post={caller: Account(storage=storage)})


@pytest.mark.parametrize("retired", [True, False])
@pytest.mark.parametrize("clear", [False, True])
def test_disabled_key_authorizes_no_delegation(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    clear: bool,
    retired: bool,
) -> None:
    """
    Skip an EIP-7702 authorization signed by an account whose delegation
    is ECDSA-disabled, also one that would clear the delegation, and let
    the account's code redelegate it. The same authorization applies
    while the key is not retired.
    """
    wallet = pre.deploy_contract(code=WALLET)
    other = pre.deploy_contract(code=Op.STOP)
    last = pre.deploy_contract(code=Op.INVALID)
    account = pre.fund_eoa(delegation=wallet)
    relayer = pre.fund_eoa()
    txs = []
    if retired:
        txs.append(
            Transaction(
                sender=relayer,
                to=account,
                data=word(wallet),
                gas_limit=200_000,
            )
        )
    txs.append(
        Transaction(
            sender=relayer,
            to=other,
            gas_limit=200_000,
            authorization_list=[
                AuthorizationTuple(
                    address=0 if clear else other, nonce=1, signer=account
                )
            ],
        )
    )
    if retired:
        txs.append(
            Transaction(
                sender=relayer,
                to=account,
                data=word(last),
                gas_limit=200_000,
            )
        )
        after = Account(code=ECDSA_DISABLED + last, nonce=1, storage={1: 1})
    else:
        after = Account(code=b"" if clear else ECDSA_ENABLED + other, nonce=2)
    blockchain_test(pre=pre, blocks=[Block(txs=txs)], post={account: after})
