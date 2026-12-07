"""
Mempool fixtures with steps, replayed against a live client.

A test passes when the client was seen to hold what every `expect`
step of its fixture says. It fails when the client holds what a step
expects absent, lacks what a step expects pending, or the run could
not tell. It is skipped only when the client cannot perform a step.
"""

import time
from typing import Any, Callable, Dict, List, NoReturn, Optional, Sequence, Set

import pytest

from execution_testing.base_types import Bytes, Hash
from execution_testing.devp2p.gossip import GossipPeer
from execution_testing.devp2p.protocol import ProtocolError
from execution_testing.fixtures import MempoolFixture
from execution_testing.fixtures.mempool import FixtureExpect, FixtureStep

from .harness import (
    AS_EXPECTED,
    BLOCK_ALTERED,
    BLOCK_FAILED,
    BLOCK_UNCONFIRMED,
    HEAD_DIFFERS,
    INCONCLUSIVE,
    OBSERVER_ERRORS,
    OUTCOME_OF,
    SETTLE,
    TWIN_TIMEOUT,
    UNREADABLE,
    UNSUPPORTED,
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
    return {observer.transaction_hash(raw) for raw in reply}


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


def steps_of(
    fixture: MempoolFixture,
    canary: Bytes,
    transaction_hash: Callable[[bytes], Hash],
) -> List[FixtureStep]:
    """
    Return the steps of a fixture, also of one that has a single
    transaction and whether it is broadcast.

    For a transaction that must not be broadcast, `canary` is sent
    after it and expected pending: without it, an observer that saw
    nothing could not tell a refusal from its own blindness. It shows
    less than a control of the fixture's own would: a client that
    refuses every transaction of that kind passes too.
    """
    if fixture.steps is not None:
        return fixture.steps
    assert fixture.transaction is not None and fixture.broadcast is not None
    tested = transaction_hash(fixture.transaction)
    if fixture.broadcast:
        return [
            FixtureStep(submit=[fixture.transaction]),
            FixtureStep(expect=FixtureExpect(pending=[tested])),
        ]
    return [
        FixtureStep(submit=[fixture.transaction, canary]),
        FixtureStep(
            expect=FixtureExpect(
                pending=[transaction_hash(canary)], not_pending=[tested]
            )
        ),
    ]


def inconclusive(
    pool_report: PoolReport, record: Dict[str, Any], why: str
) -> NoReturn:
    """Record that the observer could not tell, and fail the test."""
    pool_report.add(
        outcome=INCONCLUSIVE, seen=UNREADABLE, unreadable=why[:400], **record
    )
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
    """Replay a fixture on a client of its own, adding to `record`."""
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
        # What the fill ran the next head as: the block after the last.
        filled_as = fixture.next_block
        seen = AS_EXPECTED
        steps = steps_of(fixture, client.canary, client.transaction_hash)
        for index, step in enumerate(steps):
            if step.submit is not None:
                for raw in step.submit:
                    side = Side(client.submit(raw))
                    sides[side.submission.hash] = side
                continue
            if step.advance_head is not None:
                wanted_in_block = list(step.advance_head.transactions)
                in_block = client.advance_head(
                    int(step.advance_head.timestamp),
                    wanted_in_block,
                    step.advance_head.fee_recipient,
                )
                record["built_from_pool"] = client.built_from_pool
                if in_block != wanted_in_block:
                    # The state the next steps rest on is not the
                    # fixture's. A client that can only build from its
                    # pool cannot run the step; one that was given the
                    # block and built another did something unexplained.
                    seen = (
                        WRONG_BLOCK
                        if client.built_from_pool
                        else BLOCK_ALTERED
                    )
                    record["steps"].append(dict(step=index, seen=seen))
                    break
                head_at = time.monotonic()
                # From a new head on, a transaction sent before it is
                # held if the client returns it by hash: what it
                # announced before that head is no evidence either way.
                held_before |= set(sides)
                wanted_head = dict(
                    filled_as.model_dump(exclude_none=True),
                    timestamp=step.advance_head.timestamp,
                )
                built = client.head_values()
                differs = {
                    name: (int(value), built[name])
                    for name, value in wanted_head.items()
                    if built[name] != int(value)
                }
                filled_as = step.advance_head.next_block
                if differs:
                    # Fees or time the later expectations were judged
                    # with are not those the client's pool sees.
                    seen = HEAD_DIFFERS
                    record["steps"].append(
                        dict(step=index, seen=seen, differs=differs)
                    )
                    break
                statuses = client.receipt_statuses(
                    [client.transaction_hash(raw) for raw in in_block]
                )
                record["block_statuses"] = statuses
                if any(status != 1 for status in statuses):
                    # What the block was to change, it did not change, or
                    # the client does not say: no verdict rests on it.
                    seen = (
                        BLOCK_UNCONFIRMED
                        if all(status in (1, None) for status in statuses)
                        else BLOCK_FAILED
                    )
                    record["steps"].append(dict(step=index, seen=seen))
                    break
                continue
            expect = step.expect
            assert expect is not None, f"step {index} is empty"
            bounded = [
                h for limit in expect.limits for h in limit.transactions
            ]
            absent = [*expect.not_pending, *bounded]
            strangers = [
                h for h in [*absent, *expect.pending] if h not in sides
            ]
            if strangers:
                inconclusive(
                    pool_report,
                    record,
                    f"step {index}: names {len(strangers)} transaction(s) "
                    "by a hash no submission has; the fixture and this "
                    "consumer may hash a transaction differently",
                )
            try:
                for wanted in expect.pending:
                    if wanted not in held_before:
                        observer.wait_for(wanted, TWIN_TIMEOUT)
                if absent:
                    observer.wait_for(absent[-1], SETTLE)
                # The pending ones last: a reply cut short lacks them,
                # and then it shows nothing.
                named = {*absent, *expect.pending}
                unnamed = [h for h in sides if h not in named]
                asked = [*unnamed, *absent, *expect.pending]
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
                record["not_taken"] = client.not_taken()
                inconclusive(pool_report, record, f"step {index}: {error}")
            for wanted in [*absent, *expect.pending]:
                sides[wanted].served = wanted in served
                sides[wanted].announced = observer.sighting(wanted) is not None
            seen = expect_outcome(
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
            record["steps"].append(
                dict(
                    step=index,
                    seen=seen,
                    held=sum(1 for h in absent if sides[h].served),
                    of=len(absent),
                    pending_seen=sum(
                        1 for h in expect.pending if sides[h].served
                    ),
                    # Of everything submitted so far, named in this
                    # step or not, how many the client returns by hash.
                    pool=sum(1 for h in sides if h in served),
                    submitted=len(sides),
                    # Seconds from the last new head until the pool
                    # agreed with it; none if it never did, or no head.
                    settled_after=settled,
                )
            )
            if seen != AS_EXPECTED:
                break
            # Whatever was served is held, named pending or under a limit:
            # its announcement is old news at the next step.
            held_before |= {h for h in asked if sides[h].served}
        # Every submission the client refused or never got, named in
        # an `expect` or not.
        record["not_taken"] = client.not_taken()
        outcome = OUTCOME_OF[seen]
        if outcome != AS_EXPECTED:
            record["seen"] = seen
        pool_report.add(outcome=outcome, **record)
        print(outcome, record)
        if outcome in FAILING_ROWS:
            pytest.fail(f"{outcome}: {record}")
        if outcome == UNSUPPORTED:
            pytest.skip(f"{outcome}: {record}")
        assert outcome == AS_EXPECTED, outcome
    finally:
        client.close()
