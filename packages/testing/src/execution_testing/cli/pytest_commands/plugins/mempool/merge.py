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
from typing import List, Sequence

from .plugin import PoolReport


def merge(out: Path, reports: Sequence[Path]) -> None:
    """Write to `out` the rows of every report and the table of all."""
    lanes = set()
    clients: List[str] = []
    rows = []
    for report in reports:
        lines = (report / "results.jsonl").read_text().splitlines()
        table = report / "table.md"
        if not table.exists():
            # A run writes its table last: this one did not finish.
            raise ValueError(f"{report} holds no table: the run is not over")
        lanes.add(table.read_text().splitlines()[0])
        for line in lines:
            row = json.loads(line)
            if row["client"] not in clients:
                clients.append(row["client"])
            rows.append(row)
    if len(lanes) != 1:
        raise ValueError(f"the reports differ in how they submitted: {lanes}")
    (lane,) = lanes
    merged = PoolReport(
        out, clients, lane.removeprefix("Submitted by: ").removesuffix("."), 0
    )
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
