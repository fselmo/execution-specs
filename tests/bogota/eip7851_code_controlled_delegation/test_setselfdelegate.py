"""
Tests of `SETSELFDELEGATE` and the ECDSA-disabled delegation of
[EIP-7851: Code-Controlled EOA Delegation](https://eips.ethereum.org/EIPS/eip-7851).
"""

import pytest
from execution_testing import (
    Account,
    Alloc,
    AuthorizationTuple,
    Block,
    BlockchainTestFiller,
    Bytes,
    Conditional,
    Op,
    StateTestFiller,
    Storage,
    Transaction,
)

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-7851.md"
REFERENCE_SPEC_VERSION = "51325b10abbaeec54e6e3516cab8a119419b7ca5"

pytestmark = pytest.mark.valid_from("Bogota")

ECDSA_ENABLED = b"\xef\x01\x00"
ECDSA_DISABLED = b"\xef\x01\x01"

WALLET = Op.SSTORE(1, Op.SETSELFDELEGATE(Op.CALLDATALOAD(0))) + Op.STOP
"""Delegate code that stores the result of the instruction in slot 1."""


PROBE = Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)) + Op.STOP
"""Code that only runs the instruction, so a failed call means it halted."""


def word(address: bytes) -> bytes:
    """Return `address` as a 32-byte calldata word."""
    return bytes(address).rjust(32, b"\0")


def test_disables_ecdsa_and_defers_the_write(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Write `0xef0101 || delegate` when the transaction ends: a read of the
    account's code hash later in the same transaction sees the old
    indicator.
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
        data=word(new_delegate),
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


def test_zero_address_changes_nothing(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Push `0` and leave the delegation alone for the zero address."""
    wallet = pre.deploy_contract(code=WALLET)
    account = pre.fund_eoa(delegation=wallet, storage={1: 5})
    tx = Transaction(
        sender=pre.fund_eoa(), to=account, data=word(b""), gas_limit=200_000
    )
    state_test(
        pre=pre,
        tx=tx,
        post={
            account: Account(code=ECDSA_ENABLED + wallet, storage={1: 0}),
        },
    )


@pytest.mark.parametrize("call", [Op.CALL, Op.STATICCALL])
def test_halts_without_a_delegation_or_in_a_static_call(
    state_test: StateTestFiller, pre: Alloc, call: Op
) -> None:
    """
    Halt in regular code, where the account holds no delegation, and in a
    static call of a delegated account.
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
        data=word(pre.deploy_contract(code=Op.STOP)),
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


BATCHING_WALLET = Conditional(
    condition=Op.EQ(Op.CALLDATASIZE, 32),
    if_true=Op.SSTORE(1, Op.SETSELFDELEGATE(Op.CALLDATALOAD(0))),
    if_false=Op.MSTORE(0, Op.CALLDATALOAD(32))
    + Op.SSTORE(
        2,
        Op.DELEGATECALL(gas=Op.GAS, address=Op.CALLDATALOAD(0), args_size=32),
    ),
)
"""
Delegate code that runs the instruction when called with one word, and
otherwise delegate-calls the address in its first word with the second.
"""


@pytest.mark.parametrize("own_code", [True, False])
def test_only_the_delegated_code_runs_the_instruction(
    state_test: StateTestFiller, pre: Alloc, own_code: bool
) -> None:
    """
    Redelegate from a `DELEGATECALL` into a copy of the account's own
    delegate code; halt in other code the account runs by `DELEGATECALL`.
    """
    wallet = pre.deploy_contract(code=BATCHING_WALLET)
    new_delegate = pre.deploy_contract(code=Op.STOP)
    if own_code:
        reached = pre.deploy_contract(code=BATCHING_WALLET)
    else:
        reached = pre.deploy_contract(code=PROBE)
    account = pre.fund_eoa(delegation=wallet)
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=account,
        data=word(reached) + word(new_delegate),
        gas_limit=2_000_000,
    )
    if own_code:
        after = Account(
            code=ECDSA_DISABLED + new_delegate, storage={1: 1, 2: 1}
        )
    else:
        after = Account(code=ECDSA_ENABLED + wallet, storage={2: 0})
    state_test(pre=pre, tx=tx, post={account: after})


def test_disabled_key_authorizes_no_delegation(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Skip an EIP-7702 authorization signed by an account whose delegation
    is ECDSA-disabled, and let the account's code redelegate it.
    """
    wallet = pre.deploy_contract(code=WALLET)
    other = pre.deploy_contract(code=Op.STOP)
    account = pre.fund_eoa(delegation=wallet)
    relayer = pre.fund_eoa()
    disable = Transaction(
        sender=relayer, to=account, data=word(wallet), gas_limit=200_000
    )
    authorize = Transaction(
        sender=relayer,
        to=other,
        gas_limit=200_000,
        authorization_list=[
            AuthorizationTuple(address=other, nonce=1, signer=account)
        ],
    )
    redelegate = Transaction(
        sender=relayer, to=account, data=word(wallet), gas_limit=200_000
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[disable, authorize, redelegate])],
        post={
            account: Account(
                code=ECDSA_DISABLED + wallet, nonce=1, storage={1: 1}
            ),
        },
    )
