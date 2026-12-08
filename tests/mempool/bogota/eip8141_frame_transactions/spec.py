"""Defines the EIP-8141 public mempool rules the tests exercise."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Dict

from execution_testing import (
    FrameFlag,
    FrameMode,
    StaticRules,
    Transaction,
)

from tests.bogota.eip8141_frame_transactions.spec import Spec, ref_spec_8141

__all__ = ["STATIC_RULES", "MempoolRule", "MempoolSpec", "ref_spec_8141"]


@dataclass(frozen=True)
class MempoolSpec:
    """Constants of the EIP-8141 public mempool rules."""

    MAX_VERIFY_GAS = Spec.MAX_VERIFY_GAS
    MAX_VERIFY_STATE_GAS = 500_000


class MempoolRule(StrEnum):
    """
    IDs of the EIP-8141 rules of the public mempool rule set, from the
    EIP's "Mempool" section.
    """

    BANNED_OPCODE = "FRAME_TRANSACTION_VALIDATION_PREFIX_BANNED_OPCODE"
    """A banned opcode runs before the payer is set."""

    STORAGE_OUTSIDE_SENDER = (
        "FRAME_TRANSACTION_VALIDATION_PREFIX_STORAGE_OUTSIDE_SENDER"
    )
    """`SLOAD` reads storage outside `tx.sender` before the payer is set."""

    PREFIX_SHAPE = "FRAME_TRANSACTION_VALIDATION_PREFIX_SHAPE"
    """The validation prefix matches a recognized prefix shape."""

    VERIFY_GAS = "FRAME_TRANSACTION_VALIDATION_PREFIX_GAS_CAP"
    """
    Prefix execution limits plus signature validation fit
    `MAX_VERIFY_GAS`.
    """

    VERIFY_STATE_GAS = "FRAME_TRANSACTION_VALIDATION_PREFIX_STATE_GAS_CAP"
    """Prefix state limits fit `MAX_VERIFY_STATE_GAS`."""

    STATE_WRITE = "FRAME_TRANSACTION_VALIDATION_PREFIX_STATE_WRITE"
    """
    The prefix writes state only to install code at `tx.sender`, or to
    its storage, inside the first `deploy` frame.
    """

    PREFIX_REVERT = "FRAME_TRANSACTION_VALIDATION_PREFIX_REVERT"
    """No frame in the validation prefix reverts."""

    DEPLOY_INSTALLS_CODE = "FRAME_TRANSACTION_DEPLOY_FRAME_INSTALLS_CODE"
    """A `deploy` frame installs non-empty code at `tx.sender`."""

    CALL_TARGET = "FRAME_TRANSACTION_VALIDATION_PREFIX_CALL_TARGET"
    """`CALL*` and `EXTCODE*` reach only existing contracts and precompiles."""

    VERIFY_AFTER_PREFIX = "FRAME_TRANSACTION_VERIFY_FRAME_AFTER_PREFIX"
    """No `VERIFY` frame follows the validation prefix."""

    AFTER_PREFIX = "FRAME_TRANSACTION_AFTER_PREFIX_UNRESTRICTED"
    """Frames after the validation prefix are not validated."""

    PAYMASTER_LIMIT = "FRAME_TRANSACTION_NON_CANONICAL_PAYMASTER_LIMIT"
    """A non-canonical paymaster backs a bounded number of transactions."""

    PAYER_EXPOSURE = "FRAME_TRANSACTION_PAYER_EXPOSURE"
    """Pending `max_fee` on one payer does not exceed its balance."""

    EXPIRED = "FRAME_TRANSACTION_EXPIRED"
    """A transaction past its deadline is dropped."""

    REVALIDATION = "FRAME_TRANSACTION_REVALIDATION"
    """A transaction a new head invalidates is evicted."""


DECIDED = frozenset(
    {
        MempoolRule.PREFIX_SHAPE,
        MempoolRule.VERIFY_GAS,
        MempoolRule.VERIFY_STATE_GAS,
        MempoolRule.VERIFY_AFTER_PREFIX,
    }
)
"""The rules `static_verdicts` answers for; the fill holds it to them."""


def static_verdicts(tx: Transaction) -> Dict[str, bool]:
    """
    Return whether `tx` breaks each rule its frames alone decide: the
    "Structural Rules" 1, 2, 5, 6 and 8 of the EIP.

    Which frame sets the payer depends on execution, but a recognized
    prefix has one layout: any `proof` frames, an optional
    `expiry_verify`, an optional `deploy`, then `self_verify` or
    `only_verify` and `pay`. Flags are compared whole, so a frame of an
    atomic batch has no role. That a frame approving execution targets
    the sender is not checked: such a transaction is invalid otherwise,
    as is one with two expiry verifier frames or a `VERIFY` frame in an
    atomic batch.

    Where the layout is not recognized, the frames do not say where the
    prefix ends, and the rules over the prefix count as kept.
    """
    kept: Dict[str, bool] = dict.fromkeys(DECIDED, False)
    frames = list(tx.frames or [])
    if not frames:
        return kept

    def has(index: int, mode: FrameMode, flags: int) -> bool:
        return (
            index < len(frames)
            and frames[index].mode == mode
            and frames[index].flags == flags
        )

    end = 0
    while end < len(frames) and frames[end].mode == FrameMode.PROOF:
        end += 1
    if has(end, FrameMode.VERIFY, 0) and (
        frames[end].target == Spec.EXPIRY_VERIFIER
    ):
        end += 1
    if has(end, FrameMode.DEFAULT, 0):
        end += 1
    approve_both = FrameFlag.APPROVE_EXECUTION | FrameFlag.APPROVE_PAYMENT
    if has(end, FrameMode.VERIFY, approve_both):
        end += 1
    elif has(end, FrameMode.VERIFY, FrameFlag.APPROVE_EXECUTION) and has(
        end + 1, FrameMode.VERIFY, FrameFlag.APPROVE_PAYMENT
    ):
        end += 2
    else:
        return kept | {MempoolRule.PREFIX_SHAPE: True}

    prefix, body = frames[:end], frames[end:]
    return {
        MempoolRule.PREFIX_SHAPE: False,
        MempoolRule.VERIFY_GAS: (
            sum(int(f.gas_limit) for f in prefix) > MempoolSpec.MAX_VERIFY_GAS
        ),
        MempoolRule.VERIFY_STATE_GAS: (
            sum(int(f.state_gas_limit) for f in prefix)
            > MempoolSpec.MAX_VERIFY_STATE_GAS
        ),
        MempoolRule.VERIFY_AFTER_PREFIX: any(
            f.mode == FrameMode.VERIFY for f in body
        ),
    }


STATIC_RULES = StaticRules(
    rules=frozenset(MempoolRule), decided=DECIDED, judge=static_verdicts
)
"""`public-mempool-v1`: its rules, and a judge of those frames decide."""
