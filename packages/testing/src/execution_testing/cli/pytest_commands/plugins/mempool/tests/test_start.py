"""Test how a client is started on a fixture's head."""

import json
from pathlib import Path
from typing import Any, List

import pytest

from execution_testing.fixtures.mempool import (
    FixtureExpect,
    FixtureHead,
    FixtureNextBlock,
    FixtureStep,
    MempoolFixture,
)
from execution_testing.fixtures.state import FixtureConfig
from execution_testing.forks import Bogota
from execution_testing.test_types import Alloc

from .. import plugin
from ..plugin import PoolGroup, PoolReport

RAW = b"\x06" + bytes(40)


def fixture(chain_id: int = 1, **head: Any) -> MempoolFixture:
    """Return a fixture with steps whose head is genesis unless told."""
    fields = dict(
        number=0,
        timestamp=988,
        gas_limit=60_000_000,
        gas_used=30_000_000,
        base_fee_per_gas=9,
        excess_blob_gas=3,
        blob_gas_used=131_072,
    )
    return MempoolFixture(
        network=Bogota,
        config=FixtureConfig(chain_id=chain_id),
        head=FixtureHead(**(fields | head)),
        next_block=FixtureNextBlock(number=1, timestamp=1000),
        pre=Alloc(),
        steps=[
            FixtureStep(submit=[RAW]),
            FixtureStep(expect=FixtureExpect(pending=[bytes(32)])),
        ],
        mempool_ruleset="a-ruleset",
        info={"fixture-format": MempoolFixture.format_name},
    )


class StartedClient:
    """Stands in for a client: records what it was started with."""

    started: List["StartedClient"] = []

    def __init__(self, *arguments: Any) -> None:
        (
            _,
            _,
            self.fork,
            self.alloc,
            self.genesis,
            self.lane,
            self.chain,
            self.canary,
        ) = arguments
        self.warm = None
        StartedClient.started.append(self)

    def warm_up(self, transactions: Any) -> int:
        """Take the first warm-up transaction."""
        self.warm = transactions
        return 0


@pytest.fixture
def group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> PoolGroup:
    """Return a group whose clients are `StartedClient`s."""
    StartedClient.started = []
    monkeypatch.setattr(plugin, "PoolClient", StartedClient)
    no_hive: Any = None
    client_type: Any = type("Geth", (), {"name": "geth"})()
    return PoolGroup(
        no_hive, client_type, PoolReport(tmp_path, ["geth"], "rpc", 3.0)
    )


def test_a_client_starts_on_what_the_fixture_says(group: PoolGroup) -> None:
    """Fork, chain, head and state all come from the fixture."""
    client: Any = group.start(fixture(chain_id=7, timestamp=5_000))
    assert StartedClient.started == [client]
    assert (client.fork, client.chain, client.lane) == (Bogota, 7, "rpc")
    genesis = client.genesis
    assert int(genesis.timestamp) == 5_000
    assert int(genesis.gas_limit) == 60_000_000
    assert int(genesis.base_fee_per_gas) == 9
    assert int(genesis.excess_blob_gas) == 3
    # Not the gas the head used: a client may refuse such a genesis.
    assert int(genesis.gas_used) == 0 == int(genesis.blob_gas_used)
    assert group.recheck_wait == 3.0
    # Warmed up with transactions of that chain, and it left a row.
    made = plugin.warm_up_transactions(7)[0]
    assert client.warm == made[:-1] and client.canary == made[-1]
    assert [r["outcome"] for r in group.report.records] == ["TOOK-0"]


def test_a_head_field_no_genesis_has_is_refused(
    group: PoolGroup, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A field of the head that a header lacks is not dropped unseen."""
    monkeypatch.setattr(plugin, "HEAD_FIELDS_NOT_APPLIED", ("timestamp",))
    monkeypatch.setitem(
        FixtureHead.model_fields,
        "moon_phase",
        FixtureHead.model_fields["number"],
    )
    monkeypatch.setattr(FixtureHead, "moon_phase", 3, raising=False)
    with pytest.raises(ValueError, match="no \\['moon_phase'\\]"):
        group.start(fixture())


def test_a_head_that_is_no_genesis_is_refused(group: PoolGroup) -> None:
    """A client cannot be started in the middle of a chain."""
    with pytest.raises(ValueError, match="head has number"):
        group.start(fixture(number=1))
    assert StartedClient.started == []


def test_fixtures_of_both_shapes_are_collected(tmp_path: Path) -> None:
    """One with steps and one with a single transaction, by short id."""
    stepped = fixture()
    single = stepped.copy(steps=None, transaction=RAW, broadcast=True)
    (tmp_path / "some.json").write_text(
        json.dumps(
            {
                f"t.py::test_{name}[x]": fx.model_dump(
                    mode="json", by_alias=True, exclude_none=True
                )
                for name, fx in (("stepped", stepped), ("single", single))
            }
        )
    )
    found = plugin.mempool_fixtures(tmp_path)
    assert sorted(found) == ["single[x]", "stepped[x]"]
    assert found["single[x]"].steps is None and found["stepped[x]"].steps
    # A second file with the same tests would run them twice under one id.
    (tmp_path / "again.json").write_text((tmp_path / "some.json").read_text())
    with pytest.raises(pytest.UsageError, match="two fixtures are named"):
        plugin.mempool_fixtures(tmp_path)
    (tmp_path / "again.json").unlink()
    # A mempool fixture that lacks a field is refused, not left out.
    whole = (tmp_path / "some.json").read_text()
    broken = json.loads(whole)
    del broken["t.py::test_single[x]"]["mempoolRuleset"]
    (tmp_path / "some.json").write_text(json.dumps(broken))
    with pytest.raises(ValueError, match="mempoolRuleset"):
        plugin.mempool_fixtures(tmp_path)
    # Nor is one that lost what says it is a mempool fixture.
    infos: List[Any] = [{}, {"fixture-format": "mempool_tests"}, None, []]
    for info in infos:
        lost = json.loads(whole)
        lost["t.py::test_single[x]"]["_info"] = info
        (tmp_path / "some.json").write_text(json.dumps(lost))
        with pytest.raises(pytest.UsageError, match="has a mempool rule set"):
            plugin.mempool_fixtures(tmp_path)
    # Another format's fixture beside ours is passed over.
    beside = json.loads(whole)
    beside["t.py::test_state[x]"] = {"_info": {"fixture-format": "state_test"}}
    (tmp_path / "some.json").write_text(json.dumps(beside))
    assert set(plugin.mempool_fixtures(tmp_path)) == {
        "stepped[x]",
        "single[x]",
    }


def test_warm_up_keeps_enough_back(group: PoolGroup) -> None:
    """After the canary there is more than one transaction to warm up with."""
    client: Any = group.start(fixture())
    assert len(client.warm) >= 4 and client.canary not in client.warm
