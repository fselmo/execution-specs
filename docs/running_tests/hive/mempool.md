# Mempool Tests Against Live Clients (Draft)

[Mempool test fixtures](../test_formats/mempool_test.md) with `steps` can be replayed against unmodified clients in Hive. The client is started on the fixture's head and state, the steps are performed over RPC and the Engine API, and every `expect` step is judged by a devp2p peer that observes the client: a transaction is pending when the client announced it to that peer and returns it when asked by hash. The client's own reply to `eth_sendRawTransaction` never makes a transaction pending or absent. It is recorded, and it only names why a transaction expected pending was not seen: refused by the client, or accepted and never shown to the observer.

Fixtures without `steps` (a single transaction and `broadcast`) are not replayed.

## Running

1. Start Hive in [development mode](./dev_mode.md) with the clients to test.

2. Fill the fixtures with the head stamped at the current time. Clients have been seen to behave differently on a head far in the past, for example refusing a transaction with a deadline:

    ```bash
    MEMPOOL_HEAD_TIMESTAMP=$(date +%s) uv run fill tests/mempool --fork Bogota --clean --output fixtures
    ```

3. Replay them:

    ```bash
    export HIVE_SIMULATOR=http://127.0.0.1:3000
    P=packages/testing/src/execution_testing/cli/pytest_commands
    uv run pytest -c $P/pytest_ini_files/pytest-mempool.ini $P/plugins/mempool/test_pool.py \
        --mempool-fixtures fixtures --pool-report report
    ```

Each fixture gets a client of its own, so a run takes about ten seconds per fixture and client. A run is one process. To go faster, run one process per client (`-k <client name>`), each with its own `--pool-report`, and merge the reports:

```bash
uv run python -m execution_testing.cli.pytest_commands.plugins.mempool.merge report report-geth report-reth
```

Options:

- `--submit-lane rpc|peer`: send transactions with `eth_sendRawTransaction` (default), or in full from a second devp2p peer.
- `--pool-recheck-wait SECONDS`: how long a client is given after a new head to drop what the head invalidated (default 8).

## Reading the report

`report/table.md` has one row per fixture and one column per client, under a few lines that say how the run was made. `report/results.jsonl` has the detail of every row: what each `expect` step saw, every submission the client refused or never received (`not_taken`), the receipt status of a block's transactions, and `settled_after`, the seconds from a new head until the pool agreed with it. Before each fixture the client is warmed up with a few eligible transactions of the consumer's own; `results.jsonl` has a `warm_up_N` row for each.

A test fails on these outcomes:

| Outcome | Meaning |
| --- | --- |
| `ANNOUNCED-FORBIDDEN` | The client announced a transaction expected not pending. |
| `SERVED-FORBIDDEN` | The client returned by hash a transaction expected not pending. |
| `OVER-LIMIT` | The client holds more transactions of a group than its limit. |
| `TWIN-UNSEEN` | The client accepted a transaction expected pending over RPC, and the observer never saw it. |
| `INCONCLUSIVE` | The observer could not tell: a submission never arrived, or the peer connection failed. |

A test is skipped on these, because the step could not be judged. Hive records a skipped test as failed, so read the table, not Hive's pass count:

| Outcome | Meaning |
| --- | --- |
| `NOT-ADMITTED` | The client refused a transaction expected pending. Its answer is in the row. |
| `BOTH-SILENT` | Sent as a peer, a transaction expected pending was never seen. |
| `POOL-EMPTIED` | A transaction that was pending, and expected to stay, is gone. |
| `WRONG-BLOCK` | The client did not build the block an `advanceHead` step asked for. It needs `testing_buildBlockV1`. |
| `BLOCK-TX-FAILED` | A transaction of that block did not succeed. |
| `BLOCK-TX-UNCONFIRMED` | The client did not say whether a transaction of that block succeeded. |

A row can also say `ERROR` (the client did not start, or the run broke; the reason is in `results.jsonl`) or `not run`.

## Limits

- The fixture's pool `policy` is not applied to the clients.
- The client starts on a genesis that used no gas and no blob gas, since a client may refuse to start on one that did, or ignore it. The fixture's head used both so that fees carry over unchanged, so the next block's fees on the client can be lower than the fixture's `nextBlock` says.
- A fixture whose head is not block 0 is refused.
