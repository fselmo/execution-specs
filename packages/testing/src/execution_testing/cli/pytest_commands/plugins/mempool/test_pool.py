"""
EIP-8141 public mempool rules, checked against a live client.

A test passes when the client was seen to do what the EIP's rules
imply, and fails when it announced or served what they forbid, or when
the observer could not tell. Everything else is skipped with the
outcome as the reason: the EIP does not oblige a node to admit an
eligible transaction, so a stricter client breaks no rule, and a
client that announced neither transaction of a pair showed nothing.
"""

import time
from typing import Any, Dict, NoReturn, Optional, Sequence, Set

import pytest

from execution_testing.base_types import Hash
from execution_testing.devp2p.gossip import GossipPeer, transaction_hash
from execution_testing.devp2p.protocol import ProtocolError
from execution_testing.fixtures import MempoolFixture

from .harness import (
    AS_EXPECTED,
    BLOCK_FAILED,
    BLOCK_UNCONFIRMED,
    INCONCLUSIVE,
    OBSERVER_ERRORS,
    SETTLE,
    TWIN_TIMEOUT,
    WRONG_BLOCK,
    Side,
    expect_outcome,
)
from .plugin import FAILING_ROWS, PoolGroup, PoolReport


def served_by_hash(observer: GossipPeer, hashes: Sequence[Hash]) -> Set[Hash]:
    """Return which of `hashes` the client returns; raise on no reply."""
    reply = observer.fetch(hashes, TWIN_TIMEOUT)
    if reply is None:
        raise ProtocolError("no reply to the request by hash")
    return {transaction_hash(raw) for raw in reply}


def rechecking(
    served: Set[Hash],
    held_before: Set[Hash],
    absent: Sequence[Hash],
    pending: Sequence[Hash],
) -> bool:
    """
    Whether a pool may still be taking in a new head: it serves what it
    held and should have dropped, or not yet what it held and kept.
    """
    return any(h in served and h in held_before for h in absent) or any(
        h not in served and h in held_before for h in pending
    )


def inconclusive(
    pool_report: PoolReport, record: Dict[str, Any], why: str
) -> NoReturn:
    """Record that the observer could not tell, and fail the test."""
    pool_report.add(outcome=INCONCLUSIVE, unreadable=why[:400], **record)
    pytest.fail(f"{INCONCLUSIVE}: {why}")


@pytest.mark.usefixtures("hive_test")
def test_fixture_steps(
    pool_group: PoolGroup,
    pool_report: PoolReport,
    row: Dict[str, Any],
    mempool_fixture: MempoolFixture,
) -> None:
    """A client's pool holds what each `expect` step of a fixture says."""
    fixture_steps(pool_group, pool_report, row, mempool_fixture)


def fixture_steps(
    pool_group: PoolGroup,
    pool_report: PoolReport,
    record: Dict[str, Any],
    fixture: MempoolFixture,
) -> None:
    """Replay a fixture's steps on a client of its own, adding to `record`."""
    assert fixture.steps, "the fixture has no steps"
    client = pool_group.start(fixture)
    about = fixture.info.get("mempool")
    record["rules"] = about.get("rules") if isinstance(about, dict) else None
    record["ruleset"] = fixture.mempool_ruleset
    record["steps"] = []
    try:
        observer = client.ensure_observer()
        sides: Dict[Hash, Side] = {}
        held_before: Set[Hash] = set()
        head_at: Optional[float] = None
        outcome = AS_EXPECTED
        for index, step in enumerate(fixture.steps):
            if step.submit is not None:
                for raw in step.submit:
                    side = Side(client.submit(raw))
                    sides[side.submission.hash] = side
                continue
            if step.advance_head is not None:
                wanted_in_block = list(step.advance_head.transactions)
                in_block = client.advance_head(
                    int(step.advance_head.timestamp), wanted_in_block
                )
                record["built_from_pool"] = client.built_from_pool
                if in_block != [transaction_hash(r) for r in wanted_in_block]:
                    # The client built the block from its pool: the state
                    # the next steps rest on is not the fixture's.
                    outcome = WRONG_BLOCK
                    record["steps"].append(dict(step=index, outcome=outcome))
                    break
                head_at = time.monotonic()
                statuses = client.receipt_statuses(in_block)
                record["block_statuses"] = statuses
                if any(status != 1 for status in statuses):
                    # What the block was to change, it did not change, or
                    # the client does not say: no verdict rests on it.
                    outcome = (
                        BLOCK_UNCONFIRMED
                        if all(status in (1, None) for status in statuses)
                        else BLOCK_FAILED
                    )
                    record["steps"].append(dict(step=index, outcome=outcome))
                    break
                continue
            expect = step.expect
            assert expect is not None, f"step {index} is empty"
            bounded = [
                h for limit in expect.limits for h in limit.transactions
            ]
            absent = [*expect.not_pending, *bounded]
            try:
                for wanted in expect.pending:
                    if wanted not in held_before:
                        observer.wait_for(wanted, TWIN_TIMEOUT)
                if absent:
                    observer.wait_for(absent[-1], SETTLE)
                # The pending ones last: a reply cut short lacks them,
                # and then it shows nothing.
                asked = [*absent, *expect.pending]
                served = served_by_hash(observer, asked)
                # A client re-checks its pool a moment after it takes a
                # head: until then it may still serve what the head
                # invalidated, or not yet serve what it kept.
                patience = time.monotonic() + pool_group.recheck_wait
                while time.monotonic() < patience and rechecking(
                    served, held_before, absent, expect.pending
                ):
                    time.sleep(0.5)
                    served = served_by_hash(observer, asked)
                settled: Optional[float] = None
                if head_at is not None and not rechecking(
                    served, held_before, absent, expect.pending
                ):
                    settled = round(time.monotonic() - head_at, 1)
            except OBSERVER_ERRORS as error:
                inconclusive(pool_report, record, f"step {index}: {error}")
            for wanted in [*absent, *expect.pending]:
                sides[wanted].served = wanted in served
                sides[wanted].announced = observer.sighting(wanted) is not None
            outcome = expect_outcome(
                [sides[h] for h in expect.pending],
                [sides[h] for h in expect.not_pending],
                [
                    (
                        int(limit.max_pending),
                        [sides[h] for h in limit.transactions],
                    )
                    for limit in expect.limits
                ],
                sorted(held_before),
            )
            refused: Dict[str, int] = {}
            for wanted in [*absent, *expect.pending]:
                answer = sides[wanted].submission.error
                if answer is not None:
                    refused[answer] = refused.get(answer, 0) + 1
            record["steps"].append(
                dict(
                    step=index,
                    outcome=outcome,
                    held=sum(1 for h in absent if sides[h].served),
                    of=len(absent),
                    pending_seen=sum(
                        1 for h in expect.pending if sides[h].served
                    ),
                    refused=refused,
                    # Seconds from the last new head until the pool
                    # agreed with it; none if it never did, or no head.
                    settled_after=settled,
                )
            )
            if outcome != AS_EXPECTED:
                break
            # Whatever was served is held, named pending or under a limit:
            # its announcement is old news at the next step.
            held_before |= {h for h in asked if sides[h].served}
        pool_report.add(outcome=outcome, **record)
        print(outcome, record)
        if outcome in FAILING_ROWS:
            pytest.fail(f"{outcome}: {record}")
        if outcome != AS_EXPECTED:
            pytest.skip(f"{outcome}: {record}")
    finally:
        client.close()
