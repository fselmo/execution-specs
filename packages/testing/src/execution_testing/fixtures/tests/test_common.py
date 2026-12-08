"""Tests for the common fixture types."""

from typing import Any, Dict, List

import pytest

from execution_testing.base_types import Bloom, Bytes, Hash
from execution_testing.test_types.receipt_types import TransactionReceipt
from execution_testing.test_types.transaction_types import Transaction

from ..common import FixtureTransactionReceipt

LOG = {
    "address": "0x" + "11" * 20,
    "topics": ["0x" + "22" * 32],
    "data": "0x3344",
}


@pytest.mark.parametrize(
    "logs,expected_log_count",
    [
        pytest.param(None, 0, id="null_logs"),
        pytest.param([], 0, id="empty_logs"),
        pytest.param([LOG], 1, id="one_log"),
    ],
)
def test_receipt_from_t8n_logs(
    logs: List[Dict[str, Any]] | None, expected_log_count: int
) -> None:
    """Build a fixture receipt from t8n output with null, empty or set logs."""
    tx = Transaction(gas_limit=21_000).with_signature_and_sender()
    receipt = TransactionReceipt.model_validate(
        {
            "transactionHash": tx.hash,
            "status": "0x1",
            "cumulativeGasUsed": "0x5208",
            "logsBloom": Bloom(0),
            "logs": logs,
        }
    )
    fixture_receipt = FixtureTransactionReceipt.from_transaction_receipt(
        receipt, tx
    )
    assert len(fixture_receipt.logs) == expected_log_count


def _t8n_receipt(transaction_hash: Hash | None) -> TransactionReceipt:
    """Return a t8n receipt that reports `transaction_hash`."""
    return TransactionReceipt(
        transaction_hash=transaction_hash,
        status=1,
        cumulative_gas_used=21_000,
        bloom=Bloom(0),
        logs=[],
    )


@pytest.mark.parametrize(
    "reported_hash",
    [pytest.param(Hash(1), id="wrong"), pytest.param(None, id="missing")],
)
def test_receipt_for_another_transaction_fails(
    reported_hash: Hash | None,
) -> None:
    """A receipt that does not report the transaction's hash is refused."""
    tx = Transaction(gas_limit=21_000).with_signature_and_sender()
    with pytest.raises(
        ValueError,
        match=(
            f"reports transaction hash {reported_hash}, but the framework "
            f"computes {tx.hash}"
        ),
    ):
        FixtureTransactionReceipt.from_transaction_receipt(
            _t8n_receipt(reported_hash), tx
        )


def test_receipt_for_overridden_transaction() -> None:
    """
    The transition tool executes a transaction without its `rlp_override`,
    and the fixture receipt names the transaction the block body carries.
    """
    executed = Transaction(gas_limit=21_000).with_signature_and_sender()
    overridden = Transaction(gas_limit=21_000).with_signature_and_sender()
    overridden.rlp_override = Bytes(executed.rlp() + b"\x00")
    assert overridden.hash != executed.hash

    fixture_receipt = FixtureTransactionReceipt.from_transaction_receipt(
        _t8n_receipt(executed.hash), overridden
    )
    assert fixture_receipt.transaction_hash == overridden.hash
