"""Control: call a precompile address that holds code, with no delegation."""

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

ENTRIES = ["tx_to", "call", "callcode", "delegatecall", "staticcall"]

# Planted at the precompile address: a storage write, a log and 32 bytes of
# return data, each observable in the post-state if the code runs.
PLANTED = (
    Op.SSTORE(1, 0x42)
    + Op.LOG1(0, 0, 0x77)
    + Op.MSTORE(0, 0xAB)
    + Op.RETURN(0, 32)
)


@pytest.mark.valid_from("Prague")
@pytest.mark.valid_until("Amsterdam")
@pytest.mark.pre_alloc_mutable
@pytest.mark.with_all_precompiles
@pytest.mark.parametrize("entry", ENTRIES)
def test_direct_call_precompile_with_code(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    precompile: int,
    entry: str,
) -> None:
    """Fill with EELS; post={} so the expected state is EELS's own."""
    p = Address(precompile)
    pre[p] = Account(code=PLANTED, nonce=1)
    sender = pre.fund_eoa()
    if entry == "tx_to":
        to = p
    else:
        op = {
            "call": Op.CALL,
            "callcode": Op.CALLCODE,
            "delegatecall": Op.DELEGATECALL,
            "staticcall": Op.STATICCALL,
        }[entry]
        to = pre.deploy_contract(
            Op.SSTORE(0x10, op(gas=200_000, address=p))
            + Op.SSTORE(0x11, Op.RETURNDATASIZE)
            + Op.RETURNDATACOPY(0, 0, Op.RETURNDATASIZE)
            + Op.SSTORE(0x12, Op.MLOAD(0))
            + Op.SSTORE(0x13, Op.GAS)
        )
    tx = Transaction(sender=sender, to=to, gas_limit=1_000_000)
    blockchain_test(pre=pre, blocks=[Block(txs=[tx])], post={})
