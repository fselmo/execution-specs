"""
Tests of a key retirement in one frame transaction under
[EIP-7851: Code-Controlled EOA Delegation](https://eips.ethereum.org/EIPS/eip-7851).
"""

import pytest
from execution_testing import (
    EOA,
    Account,
    Address,
    Alloc,
    AuthorizationTuple,
    Block,
    BlockchainTestFiller,
    Bytecode,
    Bytes,
    Conditional,
    Frame,
    FrameFlag,
    LeanSphincsKey,
    Op,
    StateTestFiller,
    Transaction,
    TransactionException,
)

from ..eip8141_frame_transactions.spec import Spec

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-7851.md"
REFERENCE_SPEC_VERSION = "51325b10abbaeec54e6e3516cab8a119419b7ca5"

pytestmark = pytest.mark.valid_from("Bogota")

ECDSA_ENABLED = b"\xef\x01\x00"
ECDSA_DISABLED = b"\xef\x01\x01"

PQ_SLOT = 1
CHECKED_SLOT = 2

PQ_KEY = LeanSphincsKey(b"\x22" * 32)
SIG_HASH = Op.TXPARAM(Spec.TXPARAM_SIG_HASH)


def require(condition: Bytecode) -> Bytecode:
    """Revert unless `condition` holds."""
    return Conditional(
        condition=condition, if_true=Op.JUMPDEST, if_false=Op.REVERT(0, 0)
    )


VERIFY = Conditional(
    condition=Op.ISZERO(Op.SLOAD(PQ_SLOT)),
    if_true=require(
        Op.HASCLAIM(Spec.SECP256K1_VERIFIER, Op.ADDRESS, SIG_HASH)
    ),
    if_false=require(
        Op.HASCLAIM(Spec.LEANSPHINCS_VERIFIER, Op.SLOAD(PQ_SLOT), SIG_HASH)
    ),
) + Op.APPROVE(0, 0, Spec.APPROVE_EXECUTION_AND_PAYMENT)
"""Approve for the ECDSA key until a post-quantum key is stored."""

MIGRATE = (
    require(Op.EQ(Op.CALLER, Op.ADDRESS))
    + require(Op.ISZERO(Op.SLOAD(PQ_SLOT)))
    + Op.MSTORE(0, Op.ADDRESS)
    + Op.MSTORE(32, Op.CALLDATALOAD(32))
    + require(
        Op.HASCLAIM(
            Spec.LEANSPHINCS_VERIFIER, Op.CALLDATALOAD(0), Op.SHA3(0, 64)
        )
    )
    + Op.SSTORE(PQ_SLOT, Op.CALLDATALOAD(0))
    + require(Op.SETSELFDELEGATE(Op.CALLDATALOAD(32)))
    + Op.STOP
)
"""
`migrate(key, delegate)`: store a key that signed for this account and
delegate, then disable ECDSA.
"""

SELF_CHECK = (
    require(
        Op.HASCLAIM(Spec.LEANSPHINCS_VERIFIER, Op.SLOAD(PQ_SLOT), SIG_HASH)
    )
    + Op.EXTCODECOPY(Op.ADDRESS, 0, 0, 3)
    + require(Op.EQ(Op.SHR(232, Op.MLOAD(0)), int.from_bytes(ECDSA_DISABLED)))
    + Op.SSTORE(CHECKED_SLOT, 1)
    + Op.STOP
)
"""
Check that the stored key signed this transaction and that the account
now holds the ECDSA-disabled indicator.
"""

REDELEGATE = (
    require(Op.EQ(Op.CALLER, Op.ADDRESS))
    + require(Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)))
    + Op.STOP
)
"""`redelegate(delegate)`, for the account itself."""

WALLET = Conditional(
    condition=Op.ISZERO(Op.CALLDATASIZE),
    if_true=VERIFY,
    if_false=Conditional(
        condition=Op.EQ(Op.CALLDATASIZE, 64),
        if_true=MIGRATE,
        if_false=Conditional(
            condition=Op.EQ(Op.CALLDATASIZE, 32),
            if_true=REDELEGATE,
            if_false=SELF_CHECK,
        ),
    ),
)
"""
A wallet for these tests, dispatching on the size of its input: none
verifies, one word redelegates, two words migrate, anything else is the
self check.
"""

RECORDER = Op.SSTORE(0, Op.CALLER) + Op.STOP
"""Code that stores its caller."""

RECOVERING = (
    Op.CALLDATACOPY(0, 0, 128)
    + Op.POP(
        Op.CALL(
            gas=Op.GAS, address=1, args_size=128, ret_offset=128, ret_size=32
        )
    )
    + Op.SSTORE(0, Op.MLOAD(128))
    + Op.SSTORE(1, 1)
    + Op.STOP
)
"""Code that stores what `ecRecover` returns for its input."""

DIGEST = Bytes(b"signed before the key was retired").keccak256()


def word(value: bytes) -> bytes:
    """Return `value` as a 32-byte calldata word."""
    return bytes(value).rjust(32, b"\0")


def retirement(account: EOA, wallet: Address) -> Transaction:
    """Return the transaction that retires `account`'s ECDSA key."""
    possession = Bytes(word(account) + word(wallet)).keccak256()
    return Transaction(
        sender=account,
        nonce=1,
        frames=[
            Frame.proof(account),
            Frame.proof(PQ_KEY, msg=possession),
            Frame.proof(PQ_KEY),
            Frame.verify(gas_limit=60_000),
            Frame.sender(
                data=word(bytes(PQ_KEY)) + word(wallet),
                flags=FrameFlag.ATOMIC_BATCH,
                gas_limit=200_000,
                state_gas_limit=200_000,
            ),
            Frame.sender(
                data=b"\x01", gas_limit=200_000, state_gas_limit=200_000
            ),
        ],
    )


def call_as(
    account: EOA, nonce: int, proof: Frame, **call: object
) -> Transaction:
    """
    Return a frame transaction of `account` that `proof` authorizes and
    whose one `SENDER` frame is `call`.
    """
    return Transaction(
        sender=account,
        nonce=nonce,
        frames=[
            proof,
            Frame.verify(gas_limit=60_000),
            Frame.sender(gas_limit=200_000, state_gas_limit=200_000, **call),
        ],
    )


@pytest.mark.parametrize(
    "atomic,self_check_passes",
    [
        pytest.param(True, True, id="checked"),
        pytest.param(True, False, id="check_fails"),
        pytest.param(False, False, id="check_fails_outside_the_batch"),
    ],
)
def test_key_retirement_in_one_transaction(
    state_test: StateTestFiller,
    pre: Alloc,
    atomic: bool,
    self_check_passes: bool,
) -> None:
    """
    Retire the ECDSA key of a delegated account in one frame transaction:
    the key approves, a frame stores a post-quantum key and disables
    ECDSA, and a second frame checks the result under the new indicator.
    A failed check unrolls the migration when the two frames are a batch.
    """
    wallet = pre.deploy_contract(code=WALLET)
    account = pre.fund_eoa(delegation=wallet)
    possession = Bytes(word(account) + word(wallet)).keccak256()

    proofs = [Frame.proof(account), Frame.proof(PQ_KEY, msg=possession)]
    if self_check_passes:
        proofs.append(Frame.proof(PQ_KEY))
    tx = Transaction(
        sender=account,
        nonce=1,
        frames=[
            *proofs,
            Frame.verify(gas_limit=60_000),
            Frame.sender(
                data=word(bytes(PQ_KEY)) + word(wallet),
                flags=FrameFlag.ATOMIC_BATCH if atomic else 0,
                gas_limit=200_000,
                state_gas_limit=200_000,
            ),
            Frame.sender(
                data=b"\x01", gas_limit=200_000, state_gas_limit=200_000
            ),
        ],
    )

    if atomic and not self_check_passes:
        after = Account(code=ECDSA_ENABLED + wallet, storage={})
    else:
        after = Account(
            code=ECDSA_DISABLED + wallet,
            storage={
                PQ_SLOT: bytes(PQ_KEY),
                CHECKED_SLOT: int(self_check_passes),
            },
        )
    state_test(pre=pre, tx=tx, post={account: after})


@pytest.mark.parametrize(
    "migrated",
    [pytest.param(True, marks=pytest.mark.exception_test), False],
)
@pytest.mark.parametrize("old_path", ["ecdsa_transaction", "ecdsa_proof"])
def test_retired_key_sends_no_transaction(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    migrated: bool,
    old_path: str,
) -> None:
    """
    Reject a transaction the ECDSA key authorizes once the key is
    retired: one it signs itself, and a frame transaction carrying its
    secp256k1 proof. Both are valid for the same account before. The
    first is the protocol's rule; the proof still verifies, and it is the
    wallet that no longer approves for it once it stores another key.
    """
    wallet = pre.deploy_contract(code=WALLET)
    account = pre.fund_eoa(delegation=wallet)
    recorder = pre.deploy_contract(code=RECORDER)
    nonce = 2 if migrated else 1

    if old_path == "ecdsa_transaction":
        tx = Transaction(
            sender=account, nonce=nonce, to=recorder, gas_limit=200_000
        )
        error = TransactionException.SENDER_NOT_EOA
    else:
        tx = call_as(account, nonce, Frame.proof(account), target=recorder)
        error = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION

    blocks = []
    if migrated:
        tx.error = error
        blocks.append(Block(txs=[retirement(account, wallet)]))
        blocks.append(Block(txs=[tx], exception=error))
        recorded = Account(storage={})
    else:
        blocks.append(Block(txs=[tx]))
        recorded = Account(storage={0: account})
    blockchain_test(pre=pre, blocks=blocks, post={recorder: recorded})


@pytest.mark.parametrize("migrated", [True, False])
def test_retired_key_authorizes_no_delegation(
    blockchain_test: BlockchainTestFiller, pre: Alloc, migrated: bool
) -> None:
    """
    Skip an EIP-7702 authorization the ECDSA key signs once the key is
    retired. The same authorization redelegates the account before.
    """
    wallet = pre.deploy_contract(code=WALLET)
    other = pre.deploy_contract(code=Op.STOP)
    account = pre.fund_eoa(delegation=wallet)
    authorize = Transaction(
        sender=pre.fund_eoa(),
        to=other,
        gas_limit=200_000,
        authorization_list=[
            AuthorizationTuple(
                address=other, nonce=2 if migrated else 1, signer=account
            )
        ],
    )
    if migrated:
        txs = [retirement(account, wallet), authorize]
        code = ECDSA_DISABLED + wallet
    else:
        txs = [authorize]
        code = ECDSA_ENABLED + other
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=txs)],
        post={account: Account(code=code)},
    )


@pytest.mark.parametrize("migrated", [True, False])
def test_retired_key_is_not_recovered(
    blockchain_test: BlockchainTestFiller, pre: Alloc, migrated: bool
) -> None:
    """
    Return nothing from `ecRecover` for a signature of the ECDSA key once
    the key is retired. The same signature recovers the account before.
    """
    wallet = pre.deploy_contract(code=WALLET)
    account = pre.fund_eoa(delegation=wallet)
    recovering = pre.deploy_contract(code=RECOVERING)
    signature = account.sign_message(DIGEST)
    recover = Transaction(
        sender=pre.fund_eoa(),
        to=recovering,
        data=DIGEST + word(bytes([27 + signature[0]])) + signature[1:],
        gas_limit=300_000,
    )
    txs = [retirement(account, wallet), recover] if migrated else [recover]
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=txs)],
        post={
            recovering: Account(storage={0: 0 if migrated else account, 1: 1}),
        },
    )


@pytest.mark.parametrize(
    "new_path", ["call", "redelegate", "redelegate_twice"]
)
def test_post_quantum_key_controls_the_account(
    blockchain_test: BlockchainTestFiller, pre: Alloc, new_path: str
) -> None:
    """
    After the retirement, authorize a frame transaction with the stored
    key's proof alone: to make a call as the account, to redelegate it,
    and to redelegate it again in the next frame, which already runs the
    code the first frame delegated to.
    """
    wallet = pre.deploy_contract(code=WALLET)
    next_wallet = pre.deploy_contract(code=WALLET + Op.STOP)
    account = pre.fund_eoa(delegation=wallet)
    recorder = pre.deploy_contract(code=RECORDER)

    if new_path == "call":
        tx = call_as(account, 2, Frame.proof(PQ_KEY), target=recorder)
        post = {recorder: Account(storage={0: account})}
    elif new_path == "redelegate":
        tx = call_as(account, 2, Frame.proof(PQ_KEY), data=word(next_wallet))
        post = {account: Account(code=ECDSA_DISABLED + next_wallet)}
    else:
        last_wallet = pre.deploy_contract(code=WALLET + Op.INVALID)
        tx = call_as(account, 2, Frame.proof(PQ_KEY), data=word(next_wallet))
        assert tx.frames is not None
        tx.frames.append(
            Frame.sender(
                data=word(last_wallet),
                gas_limit=200_000,
                state_gas_limit=200_000,
            )
        )
        post = {account: Account(code=ECDSA_DISABLED + last_wallet)}
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[retirement(account, wallet)]), Block(txs=[tx])],
        post=post,
    )
