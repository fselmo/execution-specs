# Mempool Tests (Draft)

Mempool tests check whether a client admits a single transaction to an empty transaction pool and broadcasts it, or what its pool holds after a list of steps. They produce [Mempool Test](../running_tests/test_formats/mempool_test.md) fixtures through the `mempool_test` filler.

## Where the tests live

Mempool tests live in `tests/mempool/`, apart from the consensus tests, and mirror their fork and EIP layout (for example `tests/mempool/bogota/eip8141_frame_transactions/`). The admission rules' limits look like protocol limits, so keeping the trees apart stops them from being read as consensus rules.

The framework enforces the split: tests under `tests/mempool/` can only use `mempool_test`, and `mempool_test` cannot be used anywhere else.

- Admission rule constants and rule IDs are defined in the mempool tree (the EIP directory's `spec.py`), never in a consensus `spec.py`. Rule IDs are unique within their rule set, so they name the transaction type and the check, for example `FRAME_TRANSACTION_VALIDATION_PREFIX_BANNED_OPCODE`.
- Mempool tests may import consensus test helpers. Consensus tests never import from `tests/mempool/`.

Run them with `fill tests/mempool/`.

## Writing a test

```python
@pytest.mark.parametrize(
    "storage_owner", ["sender", "callee"], ids=["sender", "callee"]
)
def test_sload_in_validation_prefix(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    storage_owner: str,
) -> None:
    """Refuse a validation prefix that reads storage outside the sender."""
    if storage_owner == "sender":
        sender = pre.deploy_contract(
            code=Op.POP(Op.SLOAD(0)) + APPROVE_ALL, balance=10**18
        )
    elif storage_owner == "callee":
        callee = pre.deploy_contract(code=Op.POP(Op.SLOAD(0)) + Op.STOP)
        sender = pre.deploy_contract(
            code=Op.POP(Op.CALL(gas=Op.GAS, address=callee)) + APPROVE_ALL,
            balance=10**18,
        )
    else:
        raise ValueError(f"unknown storage owner: {storage_owner}")

    mempool_test(
        pre=pre,
        tx=Transaction(sender=sender, nonce=1, frames=[Frame.verify()]),
        broadcast=storage_owner == "sender",
        rules=[MempoolRule.STORAGE_OUTSIDE_SENDER],
    )
```

`mempool_test` takes:

- `pre`: the state at the chain head.
- `tx`: the transaction under test. Set its `error` to the `TransactionException` the execution specification raises for it in the next block, if any.
- `env`: the next block's environment (optional). The framework derives the head from it.
- `broadcast`: whether the client must broadcast the transaction. A transaction with an `error` is never broadcast.
- `rules`: IDs of the admission rules the test exercises, from the EIP directory's `MempoolRule`. A valid transaction that is not broadcast must name the rules it breaks.
- `mempool_ruleset`: the versioned name of the admission rule set the expectation assumes. Optional: the `mempool_ruleset` fixture in `tests/mempool/conftest.py` provides it (`public-mempool-v1`). A tree for another rule set overrides the fixture in its own `conftest.py`. A test can also pass it, or parametrize `mempool_ruleset` to fill once per rule set; the test function then takes `mempool_ruleset` as an argument.
- `mempool_static_rules`: the rule set as the fill knows it, a `StaticRules`: the IDs of all its rules, the IDs of those a transaction's fields decide, and a judge that says whether a transaction breaks each of these. A test that names a rule the rule set does not have fails the fill, and so does a judge that answers for any other set of rules than the one it is said to decide. Optional in the same way: the fixture beside `mempool_ruleset` provides the EIP directory's `STATIC_RULES`. A fill without one fails.

## A test with steps

A rule that depends on other pooled transactions, or on a head that moves, is written as `steps` in place of `tx` and `broadcast`:

```python
def test_expired_transaction_is_dropped(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
) -> None:
    """Drop a transaction once the head passes its deadline."""
    deadline = head_timestamp + 7_200
    expiry = Frame(
        mode=FrameMode.VERIFY,
        flags=0,
        target=Address(EXPIRY_VERIFIER_ADDRESS),
        gas_limit=30_000,
        state_gas_limit=0,
        data=deadline.to_bytes(8, "big"),
    )
    expiring = frame_tx(pre, before=[expiry])
    control = frame_tx(pre)
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[expiring, control]),
            Expect(pending=[expiring, control]),
            AdvanceHead(timestamp=deadline + 1),
            Expect(pending=[control], not_pending=[expiring]),
        ],
        rules=[MempoolRule.EXPIRED],
    )
```

`frame_tx` is a builder from `tests/mempool/bogota/builders.py`; `env` and `head_timestamp` are fixtures from `tests/mempool/conftest.py`.

- `Submit(txs)` hands transactions to the pool, in order.
- `AdvanceHead(timestamp, txs)` makes a block with exactly `txs` the new head. They need not have been submitted.
- `Expect(pending, not_pending, at_most)` says what the pool holds. `at_most=[(count, group)]` bounds how many of `group` may be pending, for a rule that does not say which. `count` is at least one and below the size of `group`: a group of which none may be pending goes in `not_pending`.

The fill refuses a test a consumer could not judge. The main rules:

- An `Expect` that names an absence (`not_pending` or `at_most`) also names a `pending` control, since a consumer that watches a node cannot tell an absent transaction from a node it cannot see.
- Every new head is run as a block on the state the head before it left, and its transactions must be valid and succeed. After it, the execution specification is asked about every expectation: a transaction expected pending must still be valid in the block after the new head, and one expected gone must not be. That block is 12 seconds after the head, with the fees the head's gas gives it.

What steps cannot express yet:

- Every expectation is judged alone on the state the last head left. A transaction that is valid only after another pooled one, such as the second nonce of a sender, cannot be expected pending.
- A new head's block carries no withdrawals, and its transactions must not depend on the hash of an earlier block: the fill does not know it.

## What the fill checks

When filling, the framework runs the transaction against the execution specification for the next block, and fails the fill unless the result matches the expectation:

| Expectation | The execution specification must |
| --- | --- |
| `broadcast=True` | accept the transaction |
| `broadcast=False` with `tx.error` set | raise `tx.error` |
| `broadcast=False` without `tx.error` | accept the transaction |

A test therefore cannot mistake a consensus rule for a mempool rule: a refusal by admission rules (`rules` without `tx.error`) of a transaction the execution specification rejects fails the fill. For a valid transaction, the fill checks the outcome against the rules its fields decide (`mempool_static_rules`): a transaction expected pending breaks none, and one expected absent breaks only rules the test names, and at least one when the test names no other kind of rule. A rule that needs execution or the pool's state is not checked: `_info.mempool.expectationSources` counts those expectations under `author`.

## Expectations the execution specification cannot check

For a refusal by a mempool rule, the fill only proves that the transaction is valid. To keep the test from refusing the transaction for an unrelated reason:

- For every refused transaction, also test the same transaction without the rule violation, expecting it to be broadcast, like `sender` and `callee` above. A client that broadcasts the fixed transaction but refuses the original can only be refusing it for that rule. A client that refuses both points at a test bug.
- Break only the rule under test, and name it in `rules`. When the transaction cannot avoid breaking several rules, name all of them and say why in a comment.
