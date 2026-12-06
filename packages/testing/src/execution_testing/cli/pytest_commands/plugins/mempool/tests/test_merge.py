"""Test merging the reports of one run per client."""

from pathlib import Path

import pytest

from ..merge import merge
from ..plugin import PoolReport


def report(directory: Path, client: str, lane: str = "rpc") -> Path:
    """Write the report of a run of `client` and return its directory."""
    run = PoolReport(directory, [client], lane, 8.0)
    run.add(client=client, test="one", outcome="KEPT", ruleset="a-rules")
    run.add(client=client, test=f"only_{client}", outcome="LOST")
    run.close()
    return directory


def test_reports_merge_into_one_table(tmp_path: Path) -> None:
    """Every row is kept, and the table has a column per client."""
    geth = report(tmp_path / "geth", "geth")
    reth = report(tmp_path / "reth", "reth")
    merge(tmp_path / "all", [geth, reth])
    rows = (tmp_path / "all" / "results.jsonl").read_text().splitlines()
    assert len(rows) == 4
    table = (tmp_path / "all" / "table.md").read_text().splitlines()
    assert table[0] == "Submitted by: rpc."
    assert table[1] == "Rule sets of the fixtures: a-rules."
    assert table[4] == "| test | geth | reth |"
    assert "| one | KEPT | KEPT |" in table
    assert "| only_geth | LOST | not run |" in table
    assert "| only_reth | not run | LOST |" in table


def test_an_unfinished_run_is_not_merged(tmp_path: Path) -> None:
    """A run that wrote no table yet would read as tests not run."""
    geth = report(tmp_path / "geth", "geth")
    reth = report(tmp_path / "reth", "reth")
    (reth / "table.md").unlink()
    with pytest.raises(ValueError, match="the run is not over"):
        merge(tmp_path / "all", [geth, reth])


def test_runs_that_submitted_differently_are_not_merged(
    tmp_path: Path,
) -> None:
    """One table says one thing about how transactions were sent."""
    geth = report(tmp_path / "geth", "geth")
    reth = report(tmp_path / "reth", "reth", lane="peer")
    with pytest.raises(ValueError, match="differ in how they submitted"):
        merge(tmp_path / "all", [geth, reth])
