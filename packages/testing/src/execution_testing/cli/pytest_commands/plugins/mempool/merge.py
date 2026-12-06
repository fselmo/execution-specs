"""
Merge the reports of mempool runs into one table.

A run is one process, and a client is slow to start. Running one
process per client, each with a `--pool-report` of its own, and merging
the reports gives the table of a single run in less time:

    python -m execution_testing.cli.pytest_commands.plugins.mempool.merge \
        OUT REPORT [REPORT ...]
"""

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Set, Tuple

from .plugin import PoolReport

LANE = "Submitted by: "
WAIT = "Seconds given to re-check after a new head: "


def said(table: List[str], start: str) -> str:
    """Return what the table's line that starts with `start` says."""
    (line,) = [line for line in table if line.startswith(start)]
    return line.removeprefix(start).removesuffix(".")


def merge(out: Path, reports: Sequence[Path]) -> None:
    """Write to `out` the rows of every report and the table of all."""
    if len({report.resolve() for report in reports}) != len(reports):
        raise ValueError("a report is named twice")
    settings: Set[Tuple[str, str]] = set()
    clients: List[str] = []
    rows: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for report in reports:
        table_file = report / "table.md"
        if not table_file.exists():
            # A run writes its table last: this one did not finish.
            raise ValueError(f"{report} holds no table: the run is not over")
        table = table_file.read_text().splitlines()
        settings.add((said(table, LANE), said(table, WAIT)))
        # The clients a run was for, also those it wrote no row for.
        (header,) = [line for line in table if line.startswith("| test |")]
        for client in header.strip("|").split("|")[1:]:
            if client.strip() not in clients:
                clients.append(client.strip())
        for line in (report / "results.jsonl").read_text().splitlines():
            row = json.loads(line)
            key = (row["client"], row["test"])
            if key in seen and not row["test"].startswith("warm_up_"):
                raise ValueError(f"two reports hold a row for {key}")
            rows.append(row)
        seen |= {(row["client"], row["test"]) for row in rows}
    if len(settings) != 1:
        raise ValueError(f"the reports were not run alike: {sorted(settings)}")
    ((lane, wait),) = settings
    merged = PoolReport(out, clients, lane, float(wait))
    for row in rows:
        merged.add(**row)
    merged.close()


def main() -> None:
    """Merge the reports named on the command line."""
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    merge(Path(sys.argv[1]), [Path(report) for report in sys.argv[2:]])


if __name__ == "__main__":
    main()
