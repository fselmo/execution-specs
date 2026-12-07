"""Test the replay of a fixture's steps against a scripted client."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence

import pytest

from execution_testing.base_types import Address, Bytes, Hash
from execution_testing.devp2p.gossip import (
    ObserverDeadError,
    SessionEnd,
    Sighting,
)
from execution_testing.fixtures.mempool import (
    FixtureAdvanceHead,
    FixtureExpect,
    FixtureNextBlock,
    FixturePendingLimit,
    FixtureStep,
)

from .. import harness, test_pool
from ..harness import Submission
from ..plugin import PoolReport

A, B, C, D = (Bytes(b"\x06" + bytes([n]) * 40) for n in (1, 2, 3, 4))
NEXT = FixtureNextBlock(number=2, timestamp=112, base_fee_per_gas=7)
FEES = Address(0xFEE)
CANARY = Bytes(b"\x02" + bytes(40))


def transaction_hash(raw: bytes) -> Hash:
    """
    Name a transaction as a fork may: not by the hash of its bytes, so a
    path that still hashes the bytes names another transaction.
    """
    return Hash(Bytes(b"fork" + bytes(raw)).keccak256())


H = {raw: transaction_hash(raw) for raw in (A, B, C, D)}


class ScriptedObserver:
    """An observer that sees what its `ScriptedClient` holds."""

    def __init__(self, client: "ScriptedClient") -> None:
        self.client = client
        self.fetched: List[List[Hash]] = []
        self.transaction_hash = transaction_hash

    def _announced(self, wanted: Hash) -> bool:
        raws = {transaction_hash(r): r for r in self.client.announced}
        return wanted in raws

    def wait_for(self, wanted: Hash, timeout: float) -> Optional[Sighting]:
        """Return a sighting of `wanted` if the client announced it."""
        del timeout
        if self.client.dead:
            raise ObserverDeadError(SessionEnd("closed", 0.0))
        return self.sighting(wanted)

    def sighting(self, wanted: Hash) -> Optional[Sighting]:
        """Return a sighting of `wanted` if the client announced it."""
        return Sighting(True, 0.0) if self._announced(wanted) else None

    def fetch(self, hashes: Sequence[Hash], timeout: float) -> List[bytes]:
        """Return what the client holds of `hashes`, lagging if scripted."""
        del timeout
        self.fetched.append(list(hashes))
        held = list(self.client.pool)
        if self.client.lag > 0:
            self.client.lag -= 1
            held = list(self.client.pool_before_head)
        elif self.client.blank > 0:
            self.client.blank -= 1
            held = []
        return [raw for raw in held if transaction_hash(raw) in hashes]


class ScriptedClient:
    """A client whose pool follows a script."""

    def __init__(self, **script: Any) -> None:
        self.refuse: List[Bytes] = script.get("refuse", [])
        self.lose: List[Bytes] = script.get("lose", [])
        self.silent: List[Bytes] = script.get("silent", [])
        self.evict: List[Bytes] = script.get("evict", [])
        self.lag: int = 0
        self.lag_after_head: int = script.get("lag", 0)
        self.blank: int = 0
        self.blank_after_head: int = script.get("blank", 0)
        self.wrong_block: bool = script.get("wrong_block", False)
        self.given_the_block: bool = script.get("given_the_block", False)
        self.block_status: Optional[int] = script.get("block_status", 1)
        self.statuses: Optional[List[Optional[int]]] = script.get("statuses")
        self.dead: bool = script.get("dead", False)
        self.pool: List[Bytes] = []
        self.pool_before_head: List[Bytes] = []
        self.announced: List[Bytes] = []
        self.advanced: List[Any] = []
        self.built_from_pool = False
        self.closed = False
        self.canary = CANARY
        self.transaction_hash = transaction_hash
        self.fee_recipients: List[Address] = []
        self.submitted: List[Bytes] = []
        self.head: Dict[str, Optional[int]] = script.get("head", {})
        self.observer = ScriptedObserver(self)

    def ensure_observer(self) -> ScriptedObserver:
        """Return the scripted observer."""
        return self.observer

    def submit(self, raw: Bytes) -> Submission:
        """Take, refuse or lose `raw` as scripted."""
        submission = Submission(transaction_hash(raw), lane="rpc")
        self.submitted.append(raw)
        if raw in self.lose:
            submission.failed = "connection reset"
        elif raw in self.refuse:
            submission.error = "refused: policy"
        else:
            submission.reply = str(submission.hash)
            self.pool.append(raw)
            if raw not in self.silent:
                self.announced.append(raw)
        return submission

    def advance_head(
        self,
        timestamp: int,
        transactions: Sequence[Bytes],
        fee_recipient: Address,
    ) -> List[Bytes]:
        """Evict what the script says the new head invalidates."""
        self.advanced.append((timestamp, list(transactions)))
        self.fee_recipients.append(fee_recipient)
        self.pool_before_head = list(self.pool)
        self.pool = [raw for raw in self.pool if raw not in self.evict]
        self.lag = self.lag_after_head
        self.blank = self.blank_after_head
        if self.wrong_block:
            self.built_from_pool = not self.given_the_block
            return [A]
        return list(transactions)

    def head_values(self) -> Dict[str, Optional[int]]:
        """Return the head the fixtures here are filled with, or scripted."""
        timestamp, _ = self.advanced[-1]
        values: Dict[str, Optional[int]] = dict(
            number=len(self.advanced),
            timestamp=timestamp,
            base_fee_per_gas=7,
            excess_blob_gas=None,
        )
        return values | self.head

    def receipt_statuses(self, hashes: Sequence[Hash]) -> List[Optional[int]]:
        """Return the scripted status for each transaction of a block."""
        if self.statuses is not None:
            return list(self.statuses)
        return [self.block_status for _ in hashes]

    def not_taken(self) -> Dict[str, int]:
        """Count what the script refused or lost."""
        return {
            name: len(raws)
            for name, raws in (("refused", self.refuse), ("lost", self.lose))
            if raws
        }

    def close(self) -> None:
        """Record the close."""
        self.closed = True


def expect(
    pending: Sequence[Bytes] = (),
    not_pending: Sequence[Bytes] = (),
    limit: Optional[int] = None,
    of: Sequence[Bytes] = (),
) -> FixtureStep:
    """Return an expect step over the hashes of the given transactions."""
    limits = []
    if limit is not None:
        limits = [
            FixturePendingLimit(
                transactions=[H[r] for r in of], max_pending=limit
            )
        ]
    return FixtureStep(
        expect=FixtureExpect(
            pending=[H[r] for r in pending],
            not_pending=[H[r] for r in not_pending],
            limits=limits,
        )
    )


HEAD_MOVES = [
    FixtureStep(submit=[A, B]),
    expect(pending=[A, B]),
    FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=100, fee_recipient=FEES, next_block=NEXT
        )
    ),
    expect(pending=[B], not_pending=[A]),
]
"""A is dropped by the new head; B, the control, stays."""

BESIDE_A_CONTROL = [
    FixtureStep(submit=[A, B]),
    expect(pending=[B], not_pending=[A]),
]

UNDER_A_LIMIT = [
    FixtureStep(submit=[A, B, C]),
    expect(pending=[C], limit=1, of=[A, B]),
]


NAMED_AFTER_THE_HEAD = [
    FixtureStep(submit=[A, C]),
    expect(pending=[A]),
    FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=100, fee_recipient=FEES, next_block=NEXT
        )
    ),
    expect(pending=[A, C]),
]
"""C is first expected after the head, when only its being served counts."""

TWO_HEADS = [
    FixtureStep(submit=[A, C]),
    expect(pending=[C]),
    FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=100, fee_recipient=FEES, next_block=NEXT
        )
    ),
    FixtureStep(submit=[B]),
    FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=112,
            fee_recipient=FEES,
            next_block=FixtureNextBlock(
                number=3, timestamp=124, base_fee_per_gas=7
            ),
        )
    ),
    expect(pending=[C], not_pending=[A, B]),
]
"""B is submitted between two heads: both make its announcement old news."""


def seen_in(row: Dict[str, Any]) -> str:
    """Return what the replay saw, having checked the outcome it gave."""
    seen = row.get("seen", harness.AS_EXPECTED)
    assert row["outcome"] == harness.OUTCOME_OF[seen]
    return str(seen)


def replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    steps: Optional[List[FixtureStep]],
    **script: Any,
) -> Any:
    """Replay `steps` on a scripted client; return how it ended and its row."""
    wait = script.pop("wait", 0.05)
    script_single = script.pop("single", None)
    client = ScriptedClient(**script)
    report = PoolReport(tmp_path, ["geth"], "rpc", wait)
    group: Any = SimpleNamespace(
        start=lambda _fixture: client, report=report, recheck_wait=wait
    )
    fixture: Any = SimpleNamespace(
        steps=steps,
        next_block=FixtureNextBlock(
            number=1, timestamp=12, base_fee_per_gas=7
        ),
        transaction=script_single[0] if script_single else None,
        broadcast=script_single[1] if script_single else None,
        info={"mempool": {"rules": ["A_RULE"]}},
        mempool_ruleset="a-ruleset",
    )
    monkeypatch.setattr(test_pool.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(test_pool, "TWIN_TIMEOUT", 0.05)
    record: Dict[str, Any] = dict(client="geth", test="replayed")
    end = "pass"
    try:
        test_pool.fixture_steps(group, report, record, fixture)
    except pytest.skip.Exception:
        end = "skip"
    except (pytest.fail.Exception, AssertionError):
        end = "fail"
    (row,) = [r for r in report.records if r["test"] == "replayed"]
    assert client.closed
    return SimpleNamespace(end=end, row=row, client=client)


@pytest.mark.parametrize(
    "steps,script,outcome,end",
    [
        (HEAD_MOVES, dict(evict=[A]), harness.AS_EXPECTED, "pass"),
        # Eviction that follows the head by a few requests still counts.
        (HEAD_MOVES, dict(evict=[A], lag=3), harness.AS_EXPECTED, "pass"),
        # So does a pool that serves nothing while it re-checks.
        (HEAD_MOVES, dict(evict=[A], blank=3), harness.AS_EXPECTED, "pass"),
        (HEAD_MOVES, dict(), harness.SERVED_FORBIDDEN, "fail"),
        (HEAD_MOVES, dict(evict=[A, B]), harness.POOL_EMPTIED, "fail"),
        (
            HEAD_MOVES,
            dict(evict=[A], wrong_block=True),
            harness.WRONG_BLOCK,
            "skip",
        ),
        # A block that differs though the client was handed it is no
        # missing capability: it fails.
        (
            HEAD_MOVES,
            dict(evict=[A], wrong_block=True, given_the_block=True),
            harness.BLOCK_ALTERED,
            "fail",
        ),
        (HEAD_MOVES, dict(refuse=[A]), harness.NOT_ADMITTED, "fail"),
        (HEAD_MOVES, dict(lose=[B]), harness.UNREADABLE, "fail"),
        (HEAD_MOVES, dict(dead=True), harness.UNREADABLE, "fail"),
        (BESIDE_A_CONTROL, dict(refuse=[A]), harness.AS_EXPECTED, "pass"),
        (BESIDE_A_CONTROL, dict(), harness.ANNOUNCED_FORBIDDEN, "fail"),
        (BESIDE_A_CONTROL, dict(silent=[A]), harness.SERVED_FORBIDDEN, "fail"),
        (BESIDE_A_CONTROL, dict(refuse=[A, B]), harness.NOT_ADMITTED, "fail"),
        (
            BESIDE_A_CONTROL,
            dict(refuse=[A], silent=[B]),
            harness.TWIN_UNSEEN,
            "fail",
        ),
        (BESIDE_A_CONTROL, dict(lose=[A]), harness.UNREADABLE, "fail"),
        (UNDER_A_LIMIT, dict(refuse=[B]), harness.AS_EXPECTED, "pass"),
        (UNDER_A_LIMIT, dict(refuse=[A, B]), harness.AS_EXPECTED, "pass"),
        (UNDER_A_LIMIT, dict(), harness.OVER_LIMIT, "fail"),
        (NAMED_AFTER_THE_HEAD, dict(), harness.AS_EXPECTED, "pass"),
        (
            NAMED_AFTER_THE_HEAD,
            dict(refuse=[C]),
            harness.NOT_ADMITTED,
            "fail",
        ),
        (NAMED_AFTER_THE_HEAD, dict(evict=[C]), harness.POOL_EMPTIED, "fail"),
        (TWO_HEADS, dict(evict=[A, B]), harness.AS_EXPECTED, "pass"),
        (TWO_HEADS, dict(evict=[A]), harness.SERVED_FORBIDDEN, "fail"),
        (TWO_HEADS, dict(evict=[B]), harness.SERVED_FORBIDDEN, "fail"),
        (TWO_HEADS, dict(evict=[A, B, C]), harness.POOL_EMPTIED, "fail"),
    ],
)
def test_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    steps: List[FixtureStep],
    script: Dict[str, Any],
    outcome: str,
    end: str,
) -> None:
    """A fixture's steps end in the outcome the client's behavior earns."""
    played = replay(tmp_path, monkeypatch, steps, **script)
    assert (seen_in(played.row), played.end) == (outcome, end)
    assert played.row["rules"] == ["A_RULE"]


def test_replay_asks_for_the_control_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reply cut short lacks the control, so it shows nothing."""
    played = replay(tmp_path, monkeypatch, BESIDE_A_CONTROL, refuse=[A])
    assert played.client.observer.fetched == [[H[A], H[B]]]


def test_replay_hands_the_block_to_the_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The head moves to the fixture's timestamp with its transactions."""
    steps = [
        FixtureStep(submit=[A, B]),
        expect(pending=[A, B]),
        FixtureStep(
            advance_head=FixtureAdvanceHead(
                timestamp=100,
                fee_recipient=FEES,
                next_block=NEXT,
                transactions=[C],
            )
        ),
        expect(pending=[B], not_pending=[A]),
    ]
    played = replay(tmp_path, monkeypatch, steps, evict=[A])
    assert played.end == "pass"
    assert played.client.advanced == [(100, [C])]
    assert played.client.fee_recipients == [FEES]
    assert played.row["block_statuses"] == [1]
    # A block whose transaction failed changed nothing: no verdict.
    failed = tmp_path / "failed"
    for number, status in enumerate((0, 2)):
        played = replay(
            failed / str(number),
            monkeypatch,
            steps,
            evict=[A],
            block_status=status,
        )
        assert (seen_in(played.row), played.end) == (
            harness.BLOCK_FAILED,
            "fail",
        )


MINED = [
    FixtureStep(submit=[A, B, C]),
    expect(pending=[A, B, C]),
    FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=100,
            fee_recipient=FEES,
            next_block=NEXT,
            transactions=[A],
        )
    ),
    expect(pending=[C], not_pending=[A, B]),
]
"""The block takes A and invalidates B; C, the control, stays."""


@pytest.mark.parametrize(
    "script,outcome,end",
    [
        (dict(evict=[A, B]), harness.AS_EXPECTED, "pass"),
        # What the block took is gone; what it invalidated must go too.
        (dict(evict=[A]), harness.SERVED_FORBIDDEN, "fail"),
        # A client that does not say whether the block's transaction
        # succeeded gives no verdict on what the block was to change.
        (
            dict(evict=[A, B], block_status=None),
            harness.BLOCK_UNCONFIRMED,
            "fail",
        ),
    ],
)
def test_replay_judges_beside_a_mined_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script: Dict[str, Any],
    outcome: str,
    end: str,
) -> None:
    """A transaction the block took does not hide one still held."""
    played = replay(tmp_path, monkeypatch, MINED, **script)
    assert (seen_in(played.row), played.end) == (outcome, end)


def test_replay_records_when_the_pool_agreed_with_the_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row says how long after a head the pool settled, if it did."""
    clock = iter(range(0, 10_000, 3))
    monkeypatch.setattr(test_pool.time, "monotonic", lambda: next(clock))
    played = replay(tmp_path / "settles", monkeypatch, HEAD_MOVES, evict=[A])
    before, after = played.row["steps"]
    assert before["settled_after"] is None
    # The clock here moves three seconds each time it is read: read
    # once at the head and once when the pool agreed.
    assert after["settled_after"] in (3.0, 6.0, 9.0, 12.0)
    assert played.row["ruleset"] == "a-ruleset"
    clock = iter(range(0, 10_000, 3))
    played = replay(tmp_path / "never", monkeypatch, HEAD_MOVES)
    assert seen_in(played.row) == harness.SERVED_FORBIDDEN
    assert played.row["steps"][-1]["settled_after"] is None


def test_the_table_names_the_rule_sets(tmp_path: Path) -> None:
    """A reader sees which rule sets the outcomes assume."""
    report = PoolReport(tmp_path, ["geth"], "rpc", 8.0)
    report.add(client="geth", test="one", outcome="KEPT", ruleset="b-rules")
    report.add(client="geth", test="two", outcome="KEPT", ruleset="a-rules")
    report.add(
        client="geth",
        test="three",
        outcome=harness.MISSING_PENDING,
        seen=harness.NOT_ADMITTED,
    )
    report.close()
    table = (tmp_path / "table.md").read_text()
    assert f"| three | MISSING-PENDING ({harness.NOT_ADMITTED}) |" in table
    said = table.split("\n\n")[0]
    assert "Rule sets of the fixtures: a-rules, b-rules." in said
    assert "Seconds given to re-check after a new head: 8.0." in said
    assert "policy" in said and "blob gas their head used" in said


@pytest.mark.parametrize("wait", [-1.0, float("inf"), float("nan")])
def test_a_wait_that_is_no_time_is_refused(
    tmp_path: Path, wait: float
) -> None:
    """A wait decides outcomes: it is a number of seconds, or the run stops."""
    with pytest.raises(pytest.UsageError, match="--pool-recheck-wait"):
        PoolReport(tmp_path, ["geth"], "rpc", wait)


def test_the_wait_given_is_the_wait_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no time to re-check, a pool that lags is caught lagging."""
    played = replay(tmp_path, monkeypatch, HEAD_MOVES, evict=[A], lag=3)
    assert seen_in(played.row) == harness.AS_EXPECTED
    played = replay(
        tmp_path / "none", monkeypatch, HEAD_MOVES, wait=0, evict=[A], lag=3
    )
    assert seen_in(played.row) == harness.SERVED_FORBIDDEN


def test_a_row_names_every_submission_not_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also one no `expect` names, and one that never arrived."""
    steps = [FixtureStep(submit=[A, B, C]), expect(pending=[A])]
    played = replay(tmp_path, monkeypatch, steps, refuse=[B], lose=[C])
    assert seen_in(played.row) == harness.AS_EXPECTED
    assert played.row["not_taken"] == {"refused": 1, "lost": 1}
    played = replay(tmp_path / "lost", monkeypatch, steps, lose=[A])
    assert seen_in(played.row) == harness.UNREADABLE
    assert played.row["not_taken"] == {"lost": 1}


@pytest.mark.parametrize(
    "statuses,outcome",
    [
        ([0, None], harness.BLOCK_FAILED),
        ([None, 1], harness.BLOCK_UNCONFIRMED),
        ([1, 2], harness.BLOCK_FAILED),
    ],
)
def test_a_block_is_judged_by_all_its_transactions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    statuses: List[Optional[int]],
    outcome: str,
) -> None:
    """One failure is a failure; else one unknown is unknown."""
    steps = [
        FixtureStep(submit=[A, B]),
        expect(pending=[A, B]),
        FixtureStep(
            advance_head=FixtureAdvanceHead(
                timestamp=100,
                fee_recipient=FEES,
                next_block=NEXT,
                transactions=[C, C],
            )
        ),
        expect(pending=[B], not_pending=[A]),
    ]
    played = replay(tmp_path, monkeypatch, steps, evict=[A], statuses=statuses)
    assert seen_in(played.row) == outcome


@pytest.mark.parametrize(
    "broadcast,script,seen,end",
    [
        (True, dict(), harness.AS_EXPECTED, "pass"),
        (True, dict(refuse=[A]), harness.NOT_ADMITTED, "fail"),
        (True, dict(silent=[A]), harness.TWIN_UNSEEN, "fail"),
        # Not to be broadcast: absent, beside the canary sent after it.
        (False, dict(refuse=[A]), harness.AS_EXPECTED, "pass"),
        (False, dict(), harness.ANNOUNCED_FORBIDDEN, "fail"),
        (False, dict(silent=[A]), harness.SERVED_FORBIDDEN, "fail"),
        # Without the canary nothing shows the observer could see.
        (False, dict(refuse=[A, CANARY]), harness.NOT_ADMITTED, "fail"),
        (False, dict(refuse=[A], lose=[CANARY]), harness.UNREADABLE, "fail"),
    ],
)
def test_replay_of_a_single_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    broadcast: bool,
    script: Dict[str, Any],
    seen: str,
    end: str,
) -> None:
    """A fixture without steps is its transaction and whether it is seen."""
    played = replay(
        tmp_path, monkeypatch, None, single=(A, broadcast), **script
    )
    assert (seen_in(played.row), played.end) == (seen, end)
    # The canary goes after the transaction it vouches for, and only
    # when an absence needs vouching for.
    assert played.client.submitted == ([A] if broadcast else [A, CANARY])


@pytest.mark.parametrize(
    "head",
    [
        dict(base_fee_per_gas=6),
        dict(number=5),
        dict(timestamp=101),
        dict(base_fee_per_gas=None),
    ],
)
def test_a_head_unlike_the_fixtures_gives_no_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, head: Dict[str, Any]
) -> None:
    """What follows was judged with fees and time the client does not have."""
    played = replay(tmp_path, monkeypatch, HEAD_MOVES, evict=[A], head=head)
    assert (seen_in(played.row), played.end) == (harness.HEAD_DIFFERS, "fail")
    (name,) = head
    assert name in played.row["steps"][-1]["differs"]


def test_each_head_is_compared_with_the_block_before_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second head is the block the first step said comes next."""
    steps = [
        FixtureStep(submit=[A, B]),
        expect(pending=[A, B]),
        FixtureStep(
            advance_head=FixtureAdvanceHead(
                timestamp=100, fee_recipient=FEES, next_block=NEXT
            )
        ),
        FixtureStep(
            advance_head=FixtureAdvanceHead(
                timestamp=200, fee_recipient=FEES, next_block=NEXT
            )
        ),
        expect(pending=[B], not_pending=[A]),
    ]
    played = replay(tmp_path, monkeypatch, steps, evict=[A])
    assert seen_in(played.row) == harness.AS_EXPECTED
    late = NEXT.copy(base_fee_per_gas=9)
    steps[2] = FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=100, fee_recipient=FEES, next_block=late
        )
    )
    played = replay(tmp_path / "late", monkeypatch, steps, evict=[A])
    assert seen_in(played.row) == harness.HEAD_DIFFERS
    assert played.row["steps"][-1]["step"] == 3


def test_every_sight_has_the_outcome_the_docs_give_it() -> None:
    """Written out here, not read back from the table under test."""
    assert harness.OUTCOME_OF == {
        harness.AS_EXPECTED: "AS-EXPECTED",
        harness.ANNOUNCED_FORBIDDEN: "HELD-FORBIDDEN",
        harness.SERVED_FORBIDDEN: "HELD-FORBIDDEN",
        harness.OVER_LIMIT: "HELD-FORBIDDEN",
        harness.NOT_ADMITTED: "MISSING-PENDING",
        harness.TWIN_UNSEEN: "MISSING-PENDING",
        harness.BOTH_SILENT: "MISSING-PENDING",
        harness.POOL_EMPTIED: "MISSING-PENDING",
        harness.UNREADABLE: "INCONCLUSIVE",
        harness.BLOCK_FAILED: "INCONCLUSIVE",
        harness.BLOCK_UNCONFIRMED: "INCONCLUSIVE",
        harness.HEAD_DIFFERS: "INCONCLUSIVE",
        harness.BLOCK_ALTERED: "INCONCLUSIVE",
        harness.WRONG_BLOCK: "UNSUPPORTED",
    }
    assert set(harness.FAILING) == {
        "HELD-FORBIDDEN",
        "MISSING-PENDING",
        "INCONCLUSIVE",
    }


UNNAMED_BEFORE = [
    FixtureStep(submit=[A, B, C, D]),
    expect(pending=[C]),
    FixtureStep(
        advance_head=FixtureAdvanceHead(
            timestamp=100, fee_recipient=FEES, next_block=NEXT
        )
    ),
    expect(pending=[C], not_pending=[A], limit=1, of=[B, D]),
]
"""A, B and D are first named after the head: announced before it, as all."""


@pytest.mark.parametrize(
    "script,seen,end",
    [
        (dict(evict=[A, B]), harness.AS_EXPECTED, "pass"),
        (dict(evict=[A, B, D]), harness.AS_EXPECTED, "pass"),
        (dict(evict=[B]), harness.SERVED_FORBIDDEN, "fail"),
        (dict(evict=[A]), harness.OVER_LIMIT, "fail"),
        # Never taken, they are absent after the head as before it.
        (dict(refuse=[A, B]), harness.AS_EXPECTED, "pass"),
        (dict(evict=[A, B, C]), harness.POOL_EMPTIED, "fail"),
        (dict(evict=[A, B], refuse=[C]), harness.NOT_ADMITTED, "fail"),
    ],
)
def test_after_a_head_only_what_is_served_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script: Dict[str, Any],
    seen: str,
    end: str,
) -> None:
    """An announcement made before a head says nothing after it."""
    played = replay(tmp_path, monkeypatch, UNNAMED_BEFORE, **script)
    assert (seen_in(played.row), played.end) == (seen, end)


def test_a_row_counts_the_whole_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each step says how many of all the submissions the client holds."""
    played = replay(tmp_path, monkeypatch, UNNAMED_BEFORE, evict=[A, B])
    before, after = played.row["steps"]
    assert (before["pool"], before["submitted"]) == (4, 4)
    assert (after["pool"], after["submitted"]) == (2, 4)


def test_a_hash_no_submission_has_is_named_in_the_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fixture filled with another hash function says so, not KeyError."""
    stranger = FixtureStep(
        expect=FixtureExpect(pending=[Hash(1)], not_pending=[])
    )
    played = replay(tmp_path, monkeypatch, [FixtureStep(submit=[A]), stranger])
    assert played.end == "fail"
    assert played.row["outcome"] == harness.INCONCLUSIVE
    assert "no submission has" in played.row["unreadable"]
