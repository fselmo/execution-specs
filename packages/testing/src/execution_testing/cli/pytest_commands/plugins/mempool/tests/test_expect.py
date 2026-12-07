"""Test how one `expect` step of a fixture is judged."""

from pathlib import Path
from typing import Any, List, Optional, Tuple

import pytest

from execution_testing.base_types import Hash
from execution_testing.forks import Bogota, PragueToOsakaAtTime15k, get_forks
from execution_testing.test_types import EOA, Frame, Transaction

from .. import harness, plugin
from ..harness import (
    ANNOUNCED_FORBIDDEN,
    BOTH_SILENT,
    POOL_EMPTIED,
    SERVED_FORBIDDEN,
    TWIN_UNSEEN,
    UNREADABLE,
    Side,
    Submission,
)


def step_side(
    number: int,
    announced: bool = False,
    served: Optional[bool] = False,
    reply: Optional[str] = "0x01",
    error: Optional[str] = None,
    failed: Optional[str] = None,
    lane: str = "rpc",
) -> Side:
    """Return what was seen of transaction `number` at an expect step."""
    submission = Submission(
        Hash(number), reply=reply, error=error, failed=failed, lane=lane
    )
    return Side(submission, announced=announced, served=served)


HELD: Any = dict(announced=True, served=True)


@pytest.mark.parametrize(
    "pending,not_pending,limits,held_before,outcome",
    [
        ([step_side(1, **HELD)], [step_side(2)], [], [], "AS-EXPECTED"),
        ([step_side(1, **HELD)], [], [], [], "AS-EXPECTED"),
        (
            [step_side(1, **HELD)],
            [step_side(2, announced=True)],
            [],
            [],
            ANNOUNCED_FORBIDDEN,
        ),
        (
            [step_side(1, **HELD)],
            [step_side(2, served=True)],
            [],
            [],
            SERVED_FORBIDDEN,
        ),
        # A forbidden one seen is evidence without the control.
        (
            [step_side(1)],
            [step_side(2, served=True)],
            [],
            [],
            SERVED_FORBIDDEN,
        ),
        # An old announcement of one held before says nothing now.
        (
            [step_side(1, **HELD)],
            [step_side(2, announced=True)],
            [],
            [Hash(1), Hash(2)],
            "AS-EXPECTED",
        ),
        (
            [step_side(1, **HELD)],
            [step_side(2, **HELD)],
            [],
            [Hash(1), Hash(2)],
            SERVED_FORBIDDEN,
        ),
        (
            [step_side(1, announced=True)],
            [step_side(2, announced=True)],
            [],
            [Hash(1), Hash(2)],
            POOL_EMPTIED,
        ),
        (
            [step_side(1, **HELD)],
            [],
            [(1, [step_side(2, **HELD), step_side(3)])],
            [],
            "AS-EXPECTED",
        ),
        (
            [step_side(1, **HELD)],
            [],
            [(1, [step_side(2, **HELD), step_side(3, **HELD)])],
            [],
            harness.OVER_LIMIT,
        ),
        # Held past the limit without a word to the observer.
        (
            [step_side(1, **HELD)],
            [],
            [(1, [step_side(2, served=True), step_side(3, served=True)])],
            [],
            harness.OVER_LIMIT,
        ),
        (
            [step_side(1, **HELD)],
            [],
            [
                (
                    1,
                    [
                        step_side(2, announced=True),
                        step_side(3, announced=True),
                    ],
                )
            ],
            [],
            harness.OVER_LIMIT,
        ),
        # The control was refused, accepted and unseen, or never sent.
        (
            [step_side(1, reply=None, error="refused")],
            [step_side(2)],
            [],
            [],
            harness.NOT_ADMITTED,
        ),
        ([step_side(1)], [step_side(2)], [], [], TWIN_UNSEEN),
        ([step_side(1, served=True)], [step_side(2)], [], [], TWIN_UNSEEN),
        ([step_side(1, lane="peer")], [step_side(2)], [], [], BOTH_SILENT),
        (
            [step_side(1, reply=None, failed="reset")],
            [step_side(2)],
            [],
            [],
            UNREADABLE,
        ),
        (
            [step_side(1, **HELD)],
            [step_side(2, reply=None, failed="reset")],
            [],
            [],
            UNREADABLE,
        ),
        ([step_side(1, served=None)], [], [], [], UNREADABLE),
    ],
)
def test_expect_outcome(
    pending: List[Side],
    not_pending: List[Side],
    limits: List[Tuple[int, List[Side]]],
    held_before: List[Hash],
    outcome: str,
) -> None:
    """An expect step is named by what the observer saw beside the control."""
    assert (
        harness.expect_outcome(pending, not_pending, limits, held_before)
        == outcome
    )


def test_mempool_fixtures_are_found_by_a_short_id(tmp_path: Path) -> None:
    """Other formats' files are left out; no directory is refused."""
    with pytest.raises(pytest.UsageError, match="--input names"):
        plugin.mempool_fixtures(None)
    (tmp_path / "other.json").write_text(
        '{"a::test_one[x]": {"txbytes": "0x"}}'
    )
    with pytest.raises(pytest.UsageError, match="no mempool fixture"):
        plugin.mempool_fixtures(tmp_path)
    (tmp_path / "broken.json").write_bytes(b"\x00\xa3{")
    with pytest.raises(pytest.UsageError, match="broken.json is not JSON"):
        plugin.mempool_fixtures(tmp_path)
    assert plugin.fixture_id("tests/a.py::test_one[fork_Bogota]") == (
        "one[fork_Bogota]"
    )


def test_warm_up_transactions_bring_their_accounts() -> None:
    """Each warm-up transaction has a funded sender of its own."""
    transactions, accounts = harness.warm_up_transactions(1)
    # Signed for the chain they are sent on.
    assert not set(transactions) & set(harness.warm_up_transactions(7)[0])
    assert len(transactions) == harness.WARM_UP_COUNT == len(set(transactions))
    assert len(accounts) == harness.WARM_UP_COUNT + 1
    # Plain transfers: of no fork's new transaction type.
    assert all(raw[0] == 0x02 for raw in transactions)


def test_a_transaction_is_named_as_its_fork_names_it() -> None:
    """The hash comes from the fork's specification, also for a frame one."""
    name = harness.hash_function(Bogota)
    plain = Transaction(sender=EOA(key=1), to=0x10, gas_limit=21_000)
    frame = Transaction(sender=EOA(key=1), frames=[Frame()])
    for tx in (plain, frame):
        signed = tx.with_signature_and_sender()
        assert name(bytes(signed.rlp())) == signed.hash


def test_every_fork_with_a_specification_names_transactions() -> None:
    """
    The specification is found for a fork whose name has several words
    and for one that runs as the fork it is built on, and a fork without
    one is refused by name.
    """
    without = {}
    legacy = Transaction(
        sender=EOA(key=1), to=0x10, gas_limit=21_000, gas_price=10
    ).with_signature_and_sender()
    for fork in get_forks():
        try:
            name = harness.hash_function(fork)
        except LookupError as error:
            assert fork.name() in str(error)
            without[fork.name()] = str(error).split(fork.name())[1].strip()
            continue
        assert name(bytes(legacy.rlp())) == legacy.hash, fork.name()
    by_object = "does not name a transaction by its bytes"
    assert without == {
        "ConstantinopleFix": "",
        **dict.fromkeys(
            (
                "Frontier",
                "Homestead",
                "DAOFork",
                "TangerineWhistle",
                "SpuriousDragon",
                "Byzantium",
                "Constantinople",
                "Istanbul",
                "MuirGlacier",
            ),
            by_object,
        ),
    }
    with pytest.raises(LookupError, match="is two forks"):
        harness.hash_function(PragueToOsakaAtTime15k)


def test_the_hash_is_the_specification_of_the_fork(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whatever the fork's specification returns is the name, or it fails."""
    import ethereum.forks.bogota.transactions as bogota

    monkeypatch.setattr(
        bogota, "get_transaction_hash", lambda raw: bytes(31) + raw[:1]
    )
    assert harness.hash_function(Bogota)(b"\x06rest") == Hash(6)
    monkeypatch.delattr(bogota, "get_transaction_hash")
    with pytest.raises(AttributeError):
        harness.hash_function(Bogota)
