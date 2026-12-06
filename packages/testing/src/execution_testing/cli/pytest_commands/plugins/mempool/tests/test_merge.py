"""Test merging the reports of one run per client."""

from pathlib import Path

import pytest

from ..merge import main, merge
from ..plugin import PoolReport


def report(
    directory: Path, client: str, lane: str = "rpc", wait: float = 8.0
) -> Path:
    """Write the report of a run of `client` and return its directory."""
    run = PoolReport(directory, [client], lane, wait)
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
    assert "Seconds given to re-check after a new head: 8.0." in table
    assert "Rule sets of the fixtures: a-rules." in table
    assert "| test | geth | reth |" in table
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
    with pytest.raises(ValueError, match="not run alike"):
        merge(tmp_path / "all", [geth, reth])
    waited = report(tmp_path / "waited", "besu", wait=30.0)
    with pytest.raises(ValueError, match="not run alike"):
        merge(tmp_path / "all", [geth, waited])


def test_a_row_comes_from_one_report(tmp_path: Path) -> None:
    """Two outcomes for one test of one client are two runs, not one."""
    geth = report(tmp_path / "geth", "geth")
    with pytest.raises(ValueError, match="named twice"):
        merge(tmp_path / "all", [geth, geth])
    again = report(tmp_path / "again", "geth")
    with pytest.raises(ValueError, match="two reports hold a row"):
        merge(tmp_path / "all", [geth, again])


def test_a_client_without_a_row_keeps_its_column(tmp_path: Path) -> None:
    """A run that wrote nothing for its client still ran for it."""
    geth = report(tmp_path / "geth", "geth")
    PoolReport(tmp_path / "besu", ["besu"], "rpc", 8.0).close()
    merge(tmp_path / "all", [geth, tmp_path / "besu"])
    table = (tmp_path / "all" / "table.md").read_text().splitlines()
    assert "| test | geth | besu |" in table
    assert "| one | KEPT | not run |" in table


def test_the_command_takes_the_output_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`merge OUT REPORT...`, and usage with fewer than two names."""
    geth = report(tmp_path / "geth", "geth")
    out = tmp_path / "all"
    monkeypatch.setattr("sys.argv", ["merge", str(out), str(geth)])
    main()
    assert (out / "table.md").exists()
    monkeypatch.setattr("sys.argv", ["merge", str(out)])
    with pytest.raises(SystemExit, match="OUT REPORT"):
        main()
