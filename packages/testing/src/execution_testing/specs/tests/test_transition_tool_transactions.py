"""Test how a built block pairs the transition tool's receipts."""

from types import SimpleNamespace
from typing import Any, List, Sequence

from execution_testing.base_types import Bloom, Hash, HexNumber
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
