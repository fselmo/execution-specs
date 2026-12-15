"""EOA delegated to an EIP-8141 protocol verifier address that holds code."""

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Block,
    BlockchainTestFiller,
    Op,
    Transaction,
)

# 0x81a1 and 0x81a3 are verifiers on hegota-devnet-0; 0x81a2 is not (plain
# address), 0x02 is an ordinary precompile, "control" a normal contract.
TARGETS = [0x81A1, 0x81A2, 0x81A3, 0x02, "control"]
ENTRIES = [
    "deleg_tx_to",
    "deleg_call",
    "deleg_callcode",
    "deleg_delegatecall",
    "deleg_staticcall",
    "direct_tx_to",
    "direct_call",
    "direct_staticcall",
]

PLANTED = (
    Op.SSTORE(1, 0x42)
    + Op.LOG1(0, 0, 0x77)
    + Op.MSTORE(0, 0xAB)
    + Op.RETURN(0, 32)
)


@pytest.mark.valid_at("Bogota")
@pytest.mark.pre_alloc_mutable
@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    "target", TARGETS, ids=lambda t: t if isinstance(t, str) else hex(t)
)
def test_delegation_to_verifier_with_code(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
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
    a = pre.fund_eoa(amount=1, delegation=p)
    callee = a if entry.startswith("deleg_") else p
    kind = entry.split("_", 1)[1]
    if kind == "tx_to":
        to = callee
    else:
        op = {
            "call": Op.CALL,
            "callcode": Op.CALLCODE,
            "delegatecall": Op.DELEGATECALL,
            "staticcall": Op.STATICCALL,
        }[kind]
        to = pre.deploy_contract(
            Op.SSTORE(0x10, op(gas=200_000, address=callee))
            + Op.SSTORE(0x11, Op.RETURNDATASIZE)
            + Op.RETURNDATACOPY(0, 0, Op.RETURNDATASIZE)
            + Op.SSTORE(0x12, Op.MLOAD(0))
            + Op.SSTORE(0x13, Op.GAS)
        )
    tx = Transaction(sender=sender, to=to, gas_limit=1_000_000)
    blockchain_test(pre=pre, blocks=[Block(txs=[tx])], post={})
