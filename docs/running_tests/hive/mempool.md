# Mempool Tests Against Live Clients (Draft)

[Mempool test fixtures](../test_formats/mempool_test.md) can be replayed against unmodified clients in Hive. The client is started on the fixture's head and state, the steps are performed over RPC and the Engine API, and every `expect` step is judged by a devp2p peer that observes the client: a transaction is pending when the client announced it to that peer and returns it when asked by hash. The client's own reply to `eth_sendRawTransaction` never makes a transaction pending or absent. It is recorded, and it only names why a transaction expected pending was not seen: refused by the client, or accepted and never shown to the observer.

A fixture without `steps` is replayed as its single transaction. When that transaction must not be broadcast, the consumer sends a plain transfer of its own after it, the canary, and requires it at the observer: otherwise an observer that saw nothing could not tell a refusal from its own blindness. The canary shows less than a control the fixture brings itself, as fixtures with `steps` do: a client that refuses every transaction of that kind passes too, so read such a row beside the row of the matching `broadcast: true` fixture.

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

`report/table.md` has one row per fixture and one column per client, under a few lines that say how the run was made. `report/results.jsonl` has the detail of every row: what each `expect` step saw, how many of all the fixture's submissions the client returned by hash at that step (`pool` of `submitted`), every submission the client refused or never received (`not_taken`), the receipt status of a block's transactions, and `settled_after`, the seconds from a new head until the pool agreed with it. Before each fixture the client is warmed up with a few plain transfers of the consumer's own, which stay in its pool; `results.jsonl` has a `warm_up_N` row for each.

A row has one of five outcomes, followed by what was seen when it is not the first:

| Outcome | Test | Meaning |
| --- | --- | --- |
| `AS-EXPECTED` | passes | The client held what every `expect` step says. |
| `HELD-FORBIDDEN` | fails | The client announced or returned by hash a transaction expected not pending, or holds more of a group than its limit. |
| `MISSING-PENDING` | fails | The client does not hold a transaction expected pending: it refused it, accepted it and never showed it, or dropped it. |
| `INCONCLUSIVE` | fails | The run could not tell: a submission never arrived, the peer connection failed, a transaction of an `advanceHead` block did not succeed or has no receipt status, the new head is not the block the fixture was filled with, or the client was given an `advanceHead` block and built another. |
| `UNSUPPORTED` | skipped | The client built an `advanceHead` block from its own pool, as a client without `testing_buildBlockV1` must. |

`MISSING-PENDING` fails although no rule obliges a client to take a transaction: the fixture expects it, and a client that takes nothing would otherwise pass for one that was never tested. The client's answer is in `results.jsonl`. Hive records a skipped test as failed, so read the table, not Hive's pass count.

A row can also say `ERROR` (the client did not start, or the run broke; the reason is in `results.jsonl`) or `not run`.

## Limits

- The fixture's pool `policy` is not applied to the clients.
- The client starts on a genesis that used no gas and no blob gas, since a client may refuse to start on one that did, or ignore it. The fixture's head used both so that fees carry over unchanged. The consumer therefore compares every new head on the client (number, timestamp, base fee, excess blob gas) with the block the fixture was filled with, and ends the replay as `INCONCLUSIVE` when they differ. With the default base fee they do not.
- When the consumer's canary is refused, the row reads `MISSING-PENDING` although the fixture's own transaction was correctly absent.
- A fixture whose head is not block 0 is refused.
