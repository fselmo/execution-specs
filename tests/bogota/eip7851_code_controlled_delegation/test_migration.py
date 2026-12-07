"""
Tests of a key retirement in one frame transaction under
[EIP-7851: Code-Controlled EOA Delegation](https://eips.ethereum.org/EIPS/eip-7851).
"""

import pytest
from execution_testing import (
    Account,
    Alloc,
    Bytecode,
    Bytes,
    Conditional,
    Frame,
    FrameFlag,
    LeanSphincsKey,
    Op,
    StateTestFiller,
    Transaction,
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

WALLET = Conditional(
    condition=Op.ISZERO(Op.CALLDATASIZE),
    if_true=VERIFY,
    if_false=Conditional(
        condition=Op.EQ(Op.CALLDATASIZE, 64),
        if_true=MIGRATE,
        if_false=SELF_CHECK,
    ),
)


def word(value: bytes) -> bytes:
    """Return `value` as a 32-byte calldata word."""
    return bytes(value).rjust(32, b"\0")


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
