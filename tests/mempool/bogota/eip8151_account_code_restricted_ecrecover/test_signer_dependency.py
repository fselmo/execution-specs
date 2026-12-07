"""
Tests of the public mempool rules of
[EIP-8151: Account Code Restricted ecRecover](https://eips.ethereum.org/EIPS/eip-8151)
for frame transactions whose validation calls `ecrecover`.
"""

import pytest
from execution_testing import (
    EOA,
    Address,
    AdvanceHead,
    Alloc,
    Bytes,
    Conditional,
    Environment,
    Expect,
    MempoolTestFiller,
    Op,
    Submit,
    Transaction,
)
from execution_testing.specs.mempool import HEAD_BLOCK_TIME

from ..builders import approve, frame_tx
from .spec import MempoolRule, ref_spec_8151

REFERENCE_SPEC_GIT_PATH = ref_spec_8151.git_path
REFERENCE_SPEC_VERSION = ref_spec_8151.version

pytestmark = pytest.mark.valid_from("Bogota")

ECRECOVER = 0x01


def recovers(pre: Alloc, signer: EOA) -> Transaction:
    """
    Return a transaction whose verify code approves only while `ecrecover`
    returns `signer` for a signature that `signer` once made.

    The signature is over a fixed digest, not this transaction: anyone who
    has seen it can reuse it, so the sender need not hold the key.
    """
    digest = Bytes(b"a signature seen on chain").keccak256()
    v, r, s = signer.sign_digest(digest)
    verify_code = (
        Op.MSTORE(0, int.from_bytes(digest))
        + Op.MSTORE(32, v)
        + Op.MSTORE(64, r)
        + Op.MSTORE(96, s)
        + Op.POP(
            Op.STATICCALL(
                gas=20_000,
                address=ECRECOVER,
                args_size=128,
                ret_offset=128,
                ret_size=32,
            )
        )
        + Conditional(
            condition=Op.EQ(Op.MLOAD(128), Address(signer)),
            if_true=approve(),
            if_false=Op.REVERT(0, 0),
        )
    )
    return frame_tx(pre, code=verify_code)


@pytest.mark.parametrize("count", [2, 10, 50])
def test_signer_disables_ecdsa(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
    count: int,
) -> None:
    """
    Drop every transaction whose validation recovers a signer once that
    signer holds an ECDSA-disabled delegation: `ecrecover` then returns
    nothing for it.

    `count` senders recover one signer. A block then has the signer
    disable its key with `SETSELFDELEGATE`, and all of them are invalid
    at once. A
    transaction that recovers another signer, and one that recovers
    none, stay pending. How many of the senders a node admits is its
    own limit and is not expected here: after the block none may be
    left, however many there were.
    """
    template = pre.deploy_contract(code=Op.STOP)
    # Reverts unless the instruction succeeds, so the receipt of the
    # block's transaction says whether the signer's key is disabled.
    shell = pre.deploy_contract(
        code=Conditional(
            condition=Op.SETSELFDELEGATE(Op.CALLDATALOAD(0)),
            if_true=Op.STOP,
            if_false=Op.REVERT(0, 0),
        )
    )
    signer = pre.fund_eoa(delegation=shell)
    other_signer = pre.fund_eoa(delegation=shell)
    dependents = [recovers(pre, signer) for _ in range(count)]
    assert len({tx.sender for tx in dependents}) == count
    bystander = recovers(pre, other_signer)
    control = frame_tx(pre)
    adoption = Transaction(
        sender=pre.fund_eoa(),
        to=signer,
        data=bytes(template).rjust(32, b"\0"),
        gas_limit=200_000,
    )
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[*dependents, bystander, control]),
            Expect(pending=[bystander, control]),
            AdvanceHead(
                timestamp=head_timestamp + HEAD_BLOCK_TIME, txs=[adoption]
            ),
            Expect(pending=[bystander, control], not_pending=dependents),
        ],
        rules=[MempoolRule.SIGNER_DEPENDENCY],
    )
