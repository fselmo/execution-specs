"""EOA delegated to a precompile address that holds code in the pre-state."""

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    AuthorizationTuple,
    Block,
    BlockchainTestFiller,
    Fork,
    Op,
    Transaction,
)

TARGETS = [
    0x01,
    0x02,
    0x04,
    0x0A,
    0x0B,
    0x0C,
    0x0D,
    0x0E,
    0x0F,
    0x10,
    0x11,
    0x100,
    "control",
]
ENTRIES = [
    "tx_to",
    "tx_auth",
    "call",
    "callcode",
    "delegatecall",
    "staticcall",
    "extcode",
    "extcode_only",
]

# Code planted at the precompile address: a storage write, a log and 32
# bytes of return data, each observable in the post-state.
PLANTED = (
    Op.SSTORE(1, 0x42)
    + Op.LOG1(0, 0, 0x77)
    + Op.MSTORE(0, 0xAB)
    + Op.RETURN(0, 32)
)


@pytest.mark.valid_from("Prague")
@pytest.mark.valid_until("Amsterdam")
@pytest.mark.pre_alloc_mutable
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    "target", TARGETS, ids=lambda t: t if isinstance(t, str) else hex(t)
)
def test_delegation_to_precompile_with_code(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    fork: Fork,
    target: int | str,
    entry: str,
) -> None:
    """Fill with EELS; post={} so the expected state is EELS's own."""
    if target == "control":
        p = pre.deploy_contract(PLANTED)
    else:
        p = Address(target)
        pre[p] = Account(code=PLANTED, nonce=1)

    sender = pre.fund_eoa()
    auth = None
    if entry == "tx_auth":
        a = pre.fund_eoa(amount=0)
        auth = [AuthorizationTuple(address=p, nonce=0, signer=a)]
    else:
        a = pre.fund_eoa(amount=1, delegation=p)

    if entry in ("tx_to", "tx_auth"):
        to = a
    elif entry == "extcode_only":
        to = pre.deploy_contract(
            Op.SSTORE(0x20, Op.EXTCODESIZE(a))
            + Op.SSTORE(0x21, Op.EXTCODEHASH(a))
            + Op.EXTCODECOPY(a, 0, 0, 32)
            + Op.SSTORE(0x22, Op.MLOAD(0))
            + Op.SSTORE(0x23, Op.EXTCODESIZE(p))
            + Op.SSTORE(0x24, Op.EXTCODEHASH(p))
        )
    elif entry == "extcode":
        to = pre.deploy_contract(
            Op.SSTORE(0x20, Op.EXTCODESIZE(a))
            + Op.SSTORE(0x21, Op.EXTCODEHASH(a))
            + Op.EXTCODECOPY(a, 0, 0, 32)
            + Op.SSTORE(0x22, Op.MLOAD(0))
            + Op.SSTORE(0x23, Op.EXTCODESIZE(p))
            + Op.SSTORE(0x24, Op.EXTCODEHASH(p))
            + Op.SSTORE(0x25, Op.CALL(gas=200_000, address=a))
            + Op.SSTORE(0x26, Op.RETURNDATASIZE)
        )
    else:
        op = {
            "call": Op.CALL,
            "callcode": Op.CALLCODE,
            "delegatecall": Op.DELEGATECALL,
            "staticcall": Op.STATICCALL,
        }[entry]
        to = pre.deploy_contract(
            Op.SSTORE(0x10, op(gas=200_000, address=a))
            + Op.SSTORE(0x11, Op.RETURNDATASIZE)
            + Op.SSTORE(0x12, Op.GAS)
        )

    tx = Transaction(
        sender=sender,
        to=to,
        gas_limit=1_000_000,
        authorization_list=auth,
    )
    blockchain_test(pre=pre, blocks=[Block(txs=[tx])], post={})
