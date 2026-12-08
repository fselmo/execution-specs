"""
Test that a block fails to fill when the transition tool's transactions root
or receipt transaction hashes disagree with the framework's.
"""

from types import SimpleNamespace
from typing import Any, List, Sequence

import pytest

from execution_testing.base_types import Bloom, Bytes, Hash, HexNumber
from execution_testing.client_clis.cli_types import (
    LazyAllocJson,
    RejectedTransaction,
    Result,
    TransactionExceptionWithMessage,
    TransitionToolOutput,
)
from execution_testing.exceptions import TransactionException
from execution_testing.fixtures.blockchain import InvalidFixtureBlock
from execution_testing.forks import Shanghai
from execution_testing.test_types import (
    Alloc,
    Environment,
    Transaction,
    Withdrawal,
)
from execution_testing.test_types.receipt_types import TransactionReceipt

from ..blockchain import Block, BlockchainTest, BuiltBlock

FORK = Shanghai
GAS_USED = 21_000
INVALID = TransactionException.INSUFFICIENT_ACCOUNT_FUNDS


class _TransitionTool:
    """
    Stand-in for a transition tool that rejects the transactions at
    `rejected` and reports `transactions_trie` and one receipt per
    `receipt_hashes` entry, as the test computed them.
    """

    exception_mapper = SimpleNamespace(reliable=False)
    attests_block_access_list_hash = True

    def __init__(
        self,
        *,
        transactions_trie: Hash,
        receipt_hashes: Sequence[Hash | None],
        rejected: Sequence[int] = (),
        block_hash: Hash | None = None,
    ) -> None:
        self.transactions_trie = transactions_trie
        self.receipt_hashes = receipt_hashes
        self.rejected = rejected
        self.block_hash = block_hash

    def get_traces(self) -> None:
        """Return no traces."""
        return None

    def evaluate(self, **_kwargs: Any) -> TransitionToolOutput:
        """Return the outcome the test set up."""
        result = Result(
            state_root=Hash(0),
            transactions_trie=self.transactions_trie,
            receipts_root=Hash(0),
            logs_hash=Hash(0),
            logs_bloom=Bloom(0),
            receipts=[
                TransactionReceipt(
                    transaction_hash=tx_hash,
                    cumulative_gas_used=GAS_USED * (position + 1),
                    bloom=Bloom(0),
                    logs=[],
                )
                for position, tx_hash in enumerate(self.receipt_hashes)
            ],
            # Built without validation: validating maps a tool's message
            # through an exception mapper, which this stand-in has none of.
            rejected_transactions=[
                RejectedTransaction.model_construct(
                    index=HexNumber(index),
                    error=TransactionExceptionWithMessage(
                        exceptions=[INVALID], message="rejected"
                    ),
                )
                for index in self.rejected
            ],
            gas_used=GAS_USED * len(self.receipt_hashes),
            base_fee_per_gas=7,
            withdrawals_root=Hash(Withdrawal.list_root([])),
            block_hash=self.block_hash,
        )
        return TransitionToolOutput(
            alloc=LazyAllocJson(raw={}, _state_root=Hash(0)), result=result
        )


def _tx(nonce: int, **fields: Any) -> Transaction:
    """Return a signed transaction from the default sender."""
    return Transaction(
        nonce=nonce, gas_limit=21_000, **fields
    ).with_signature_and_sender()


def _build(
    txs: List[Transaction],
    t8n: _TransitionTool,
    *,
    invalid_tx_not_last: bool = False,
) -> BuiltBlock:
    """Run `generate_block_data` for a block of `txs` on top of block 1."""
    block = Block(
        txs=txs, exception=INVALID if any(tx.error for tx in txs) else None
    )
    return BlockchainTest(
        fork=FORK,
        pre=Alloc(),
        post=Alloc(),
        blocks=[block],
        invalid_tx_not_last=invalid_tx_not_last,
    ).generate_block_data(
        t8n=t8n,  # type: ignore[arg-type]
        block=block,
        previous_env=Environment(
            parent_gas_limit=36_000_000,
            parent_timestamp=12,
            parent_base_fee_per_gas=7,
            parent_gas_used=GAS_USED,
            block_hashes={1: Hash(1)},
        ),
        previous_alloc=Alloc(),
    )


def _receipt_hashes(built: BuiltBlock) -> List[Hash]:
    """Return the transaction hashes of the fixture block's receipts."""
    fixture_block = built.get_fixture_block()
    if isinstance(fixture_block, InvalidFixtureBlock):
        assert fixture_block.rlp_decoded is not None
        receipts = fixture_block.rlp_decoded.receipts
    else:
        receipts = fixture_block.receipts
    assert receipts is not None
    return [receipt.transaction_hash for receipt in receipts]


def test_matching_root_and_hashes_fill() -> None:
    """A transition tool that agrees with the framework fills."""
    tx = _tx(0)
    built = _build(
        [tx],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([tx])),
            receipt_hashes=[tx.hash],
        ),
    )
    assert _receipt_hashes(built) == [tx.hash]


def test_wrong_transactions_root_fails() -> None:
    """A transactions root the framework does not compute fails the fill."""
    tx = _tx(0)
    with pytest.raises(
        Exception,
        match=(
            f"block number 2: the transition tool reports transactions root "
            f"{Hash(1)}"
        ),
    ):
        _build(
            [tx],
            _TransitionTool(
                transactions_trie=Hash(1), receipt_hashes=[tx.hash]
            ),
        )


def test_root_leaves_out_rejected_transaction() -> None:
    """
    The transition tool's root covers only the transactions it executed,
    while the header's covers the whole body.
    """
    executed, rejected = _tx(0), _tx(1, error=INVALID)
    built = _build(
        [executed, rejected],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([executed])),
            receipt_hashes=[executed.hash],
            rejected=[1],
        ),
    )
    assert built.header.transactions_trie == Hash(
        Transaction.list_root([executed, rejected])
    )


def test_root_over_rejected_transaction_fails() -> None:
    """
    A transition tool whose root still covers a transaction it rejected
    fails the fill.
    """
    executed, rejected = _tx(0), _tx(1, error=INVALID)
    body_root = Hash(Transaction.list_root([executed, rejected]))
    with pytest.raises(
        Exception,
        match=f"reports transactions root {body_root}, but the framework",
    ):
        _build(
            [executed, rejected],
            _TransitionTool(
                transactions_trie=body_root,
                receipt_hashes=[executed.hash],
                rejected=[1],
            ),
        )


def test_receipt_for_rejected_transaction_fails() -> None:
    """A receipt for a transaction the transition tool rejected is refused."""
    executed, rejected = _tx(0), _tx(1, error=INVALID)
    built = _build(
        [executed, rejected],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([executed])),
            receipt_hashes=[executed.hash, rejected.hash],
            rejected=[1],
        ),
    )
    with pytest.raises(
        Exception,
        match=(
            "block number 2: the transition tool reports 2 receipts for 1 "
            "executed transactions"
        ),
    ):
        built.get_fixture_block()


def test_missing_receipt_fails() -> None:
    """Receipts that stop short of the executed transactions are refused."""
    first, second = _tx(0), _tx(1)
    built = _build(
        [first, second],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([first, second])),
            receipt_hashes=[first.hash, second.hash],
        ),
    )
    built.result.receipts.pop()
    with pytest.raises(
        Exception,
        match=(
            "block number 2: the transition tool reports 1 receipts for 2 "
            "executed transactions"
        ),
    ):
        built.get_fixture_block()


def test_receipts_pair_with_executed_transactions() -> None:
    """
    A rejected transaction ahead of an executed one has no receipt, so the
    first receipt is the executed transaction's.
    """
    rejected, executed = _tx(0, error=INVALID), _tx(1)
    built = _build(
        [rejected, executed],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([executed])),
            receipt_hashes=[executed.hash],
            rejected=[0],
        ),
        invalid_tx_not_last=True,
    )
    assert _receipt_hashes(built) == [executed.hash]


@pytest.mark.parametrize(
    "reported_hash",
    [pytest.param(Hash(2), id="wrong"), pytest.param(None, id="missing")],
)
def test_receipt_hash_mismatch_fails(reported_hash: Hash | None) -> None:
    """
    A receipt hash the framework does not compute, or none at all, fails
    the fill and names the transaction's position in the block.
    """
    first, second = _tx(0), _tx(1)
    built = _build(
        [first, second],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([first, second])),
            receipt_hashes=[first.hash, reported_hash],
        ),
    )
    with pytest.raises(
        Exception,
        match=(
            f"block number 2, transaction 1: the transition tool reports "
            f"transaction hash {reported_hash}, but the framework computes "
            f"{second.hash}"
        ),
    ):
        built.get_fixture_block()


def test_sealing_backend_needs_no_root() -> None:
    """
    A backend that seals the block reports a placeholder root, as
    `ClientBackend` does: the sealed hash covers the header's root.
    """
    tx = _tx(0)
    sealed = _build(
        [tx],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([tx])),
            receipt_hashes=[tx.hash],
        ),
    ).header.block_hash
    built = _build(
        [tx],
        _TransitionTool(
            transactions_trie=Hash(0),
            receipt_hashes=[tx.hash],
            block_hash=sealed,
        ),
    )
    assert built.header.block_hash == sealed


def test_rlp_override_is_left_out_of_root_and_hash() -> None:
    """
    The transition tool executes a transaction without its `rlp_override`,
    which only the block body carries.
    """
    executed = _tx(0)
    overridden = _tx(0)
    overridden.rlp_override = Bytes(executed.rlp() + b"\x00")
    assert overridden.hash != executed.hash

    built = _build(
        [overridden],
        _TransitionTool(
            transactions_trie=Hash(Transaction.list_root([executed])),
            receipt_hashes=[executed.hash],
        ),
    )
    assert built.header.transactions_trie == Hash(
        Transaction.list_root([overridden])
    )
    # The fixture's receipt names the transaction the body carries.
    assert _receipt_hashes(built) == [overridden.hash]
