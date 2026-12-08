"""
Pytest plugin: mempool fixtures with steps, replayed against live clients.

Every fixture gets a client of its own for each client type hive
offers, started on the fixture's head; a peer observes its pool for the
whole time. The outcome of every test is also written to
`--pool-report`, because the table of outcomes per fixture and client
is the result, more than the count of passes. A test that ends without
a row of its own, however it ends, is given one.
"""

import json
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Sequence, Tuple

import pytest
from hive.client import ClientType
from hive.testing import HiveTest

from execution_testing.fixtures import MempoolFixture
from execution_testing.test_types import Alloc

from ..execute.rpc.hive import build_genesis_header
from ..shared.helpers import is_help_or_collectonly_mode
from .harness import (
    FAILING,
    LANES,
    NEVER_ANNOUNCED,
    OBSERVER_ERRORS,
    TWIN_TIMEOUT,
    PoolClient,
    warm_up_transactions,
)

HEAD_FIELDS_NOT_APPLIED = ("gas_used", "blob_gas_used")
"""
What a fixture says of its head that a client's genesis is not given.
Measured on bogota-devnet-2 images: Nethermind does not start on a
genesis that used blob gas, and Nethermind and reth start on another
genesis than the one given when it used gas.
"""
ROW_MARK = "pool_row"
"""Marker that names the table row of a test that replays no fixture."""

ERROR = "ERROR"
FAILED = "FAILED"
SKIPPED = "SKIPPED"
PASSED = "PASSED"
WARM_UP_ERROR = "WARM-UP-ERROR"

FAILING_ROWS = frozenset({ERROR, FAILED, *FAILING})
"""
Every outcome a test fails or errors with. A phase that fails after a
row with any other outcome is given a row of its own.
"""


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add the options of the mempool tests."""
    group = parser.getgroup("mempool", "Arguments of the mempool tests")
    group.addoption(
        "--submit-lane",
        action="store",
        dest="submit_lane",
        choices=LANES,
        default="rpc",
        help=(
            "How transactions reach the client: rpc is "
            "eth_sendRawTransaction, peer is a second devp2p peer. "
            "Default: rpc."
        ),
    )
    group.addoption(
        "--input",
        action="store",
        dest="mempool_fixtures",
        type=Path,
        default=None,
        help=(
            "Directory of filled `mempool_test` fixtures, replayed "
            "against every client. Required."
        ),
    )
    group.addoption(
        "--pool-recheck-wait",
        action="store",
        dest="pool_recheck_wait",
        type=float,
        default=TWIN_TIMEOUT,
        help=(
            "Seconds a client is given after a new head to drop what the "
            f"head invalidated. Default: {TWIN_TIMEOUT}."
        ),
    )
    group.addoption(
        "--pool-report",
        action="store",
        dest="pool_report",
        type=Path,
        default=Path("pool-report"),
        help="Directory the outcome table is written to.",
    )


def distributed(config: pytest.Config) -> bool:
    """
    Whether xdist runs this session in more than one process, or this
    process is one of its workers.

    `-n` is only one way to ask for workers: `--dist` with `--tx`
    starts them too.
    """
    workers = config.getoption("dist", "no") != "no" and bool(
        config.getoption("tx", None)
    )
    return bool(
        config.getoption("numprocesses", None)
        or workers
        or hasattr(config, "workerinput")
    )


NO_TEST_OPTIONS = (
    "showfixtures",
    "show_fixtures_per_test",
    "setuponly",
    "cacheshow",
)
"""
Options of pytest under which no test body runs. `--setup-plan` is not
named: pytest sets `setuponly` for it.
"""


def writes_report(config: pytest.Config) -> bool:
    """
    Whether this run can add rows: it is not for help, a listing, or a
    look at the fixtures.
    """
    if is_help_or_collectonly_mode(config):
        return False
    return not any(config.getoption(name, False) for name in NO_TEST_OPTIONS)


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    """Keep one hive suite for the whole run and check the options."""
    config.test_suite_scope = "session"  # type: ignore[attr-defined]
    config.addinivalue_line(
        "markers",
        f"{ROW_MARK}(name): the row of the outcome table a test with a "
        "client writes to, when it replays no fixture.",
    )
    if writes_report(config):
        # First of all, and before any other plugin is configured: a
        # run refused below, or by hive for want of a simulator, must
        # not leave the table of an earlier run to pass for its own.
        table = config.getoption("pool_report") / "table.md"
        table.unlink(missing_ok=True)
    if distributed(config):
        # Every process would start the report anew, and the tests of a
        # module share one client.
        raise pytest.UsageError(
            "the mempool tests run in one process: for more, run one per "
            "client and merge the reports (see merge.py)"
        )


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """Run every test for every client, once per fixture with steps."""
    config = metafunc.config
    if "client_type" in metafunc.fixturenames:
        clients = config.hive_execution_clients  # type: ignore[attr-defined]
        metafunc.parametrize(
            "client_type",
            clients,
            ids=[client.name for client in clients],
            scope="module",
        )
    if "mempool_fixture" in metafunc.fixturenames:
        fixtures = mempool_fixtures(config.getoption("mempool_fixtures"))
        metafunc.parametrize(
            "mempool_fixture", list(fixtures.values()), ids=list(fixtures)
        )


def fixture_id(name: str) -> str:
    """Return the test function and parameters of a fixture's full id."""
    return name.split("::")[-1].removeprefix("test_")


def mempool_fixtures(directory: Optional[Path]) -> Dict[str, MempoolFixture]:
    """
    Return the mempool fixtures under `directory`, by a short id.

    No directory, or one without any, is refused: it is more likely a
    forgotten or wrong path than a wish to run nothing.
    """
    if directory is None:
        raise pytest.UsageError("--input names the directory of fixtures")
    found: Dict[str, MempoolFixture] = {}
    for path in sorted(directory.rglob("*.json")):
        try:
            content = json.loads(path.read_text())
        except ValueError as error:
            # Not skipped: a fixture that cannot be read is a test
            # that would silently not run.
            raise pytest.UsageError(f"{path} is not JSON: {error}") from error
        if not isinstance(content, dict):
            continue
        for name, raw in content.items():
            if not isinstance(raw, dict):
                continue
            info = raw.get("_info")
            fixture_format = (
                info.get("fixture-format") if isinstance(info, dict) else None
            )
            if fixture_format != MempoolFixture.format_name:
                # Another format's fixture, or an index. Not one of ours
                # that lost its format: that would be a test not run.
                if "mempoolRuleset" in raw:
                    raise pytest.UsageError(
                        f"{fixture_id(name)} in {path} has a mempool rule "
                        f"set and the format {fixture_format!r}"
                    )
                continue
            short = fixture_id(name)
            if short in found:
                raise pytest.UsageError(f"two fixtures are named {short}")
            found[short] = MempoolFixture.model_validate(raw)
    if not found:
        raise pytest.UsageError(
            f"--input {directory} holds no mempool fixture"
        )
    return found


def client_of(item: pytest.Item) -> Optional[str]:
    """Return the name of the client `item` runs against, if it has one."""
    callspec = getattr(item, "callspec", None)
    if callspec is None or "client_type" not in callspec.params:
        return None
    return callspec.params["client_type"].name


def row_of(item: pytest.Item) -> str:
    """
    Name the table row of a test with a client: the fixture it replays,
    or what its `pool_row` mark says. A test with neither is refused.
    """
    callspec = item.callspec  # type: ignore[attr-defined]
    if "mempool_fixture" in callspec.params:
        client = callspec.params["client_type"].name
        return callspec.id.removeprefix(f"{client}-")
    marker = item.get_closest_marker(ROW_MARK)
    if marker is None or len(marker.args) != 1:
        raise pytest.UsageError(
            f"{item.nodeid} runs against a client and names no table row: "
            f"mark it `{ROW_MARK}(name)`"
        )
    return str(marker.args[0])


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(
    config: pytest.Config, items: List[pytest.Item]
) -> None:
    """
    Order the tests client by client, each in the order it was written.

    Tests without a client stay where they are.

    A run without a client is refused, and so are two tests that would
    write the same row of the same client.
    """
    offered = config.hive_execution_clients  # type: ignore[attr-defined]
    if not offered and not is_help_or_collectonly_mode(config):
        # pytest would skip every test of a client and exit green.
        raise pytest.UsageError("hive offers no execution client to test")
    clients: Dict[str, int] = {}

    def key(item: pytest.Item) -> Tuple[int, str, int]:
        client = client_of(item)
        assert client is not None
        function = getattr(item, "function", None)
        code = getattr(function, "__code__", None)
        return (
            clients.setdefault(client, len(clients)),
            getattr(function, "__module__", ""),
            code.co_firstlineno if code is not None else 0,
        )

    slots = [i for i, item in enumerate(items) if client_of(item) is not None]
    writers: Dict[Tuple[Optional[str], str], pytest.Item] = {}
    for slot in slots:
        item = items[slot]
        # A test that could not name its row fails here, not mid-run.
        row = row_of(item)
        first = writers.setdefault((client_of(item), row), item)
        if getattr(first, "function", first) is not getattr(
            item, "function", item
        ):
            raise pytest.UsageError(
                f"{first.nodeid} and {item.nodeid} would both write the "
                f"row {row!r}"
            )
    ordered = sorted((items[i] for i in slots), key=key)
    for slot, item in zip(slots, ordered, strict=True):
        items[slot] = item


def pytest_sessionstart(session: pytest.Session) -> None:
    """
    Start the report before any test or fixture runs.

    An earlier run's table and rows are gone from then on, even if
    every test is deselected or the first fixture fails.
    """
    config = session.config
    if not writes_report(config):
        return
    clients = config.hive_execution_clients  # type: ignore[attr-defined]
    config.stash[REPORT] = PoolReport(
        config.getoption("pool_report"),
        [client.name for client in clients],
        config.getoption("submit_lane"),
        config.getoption("pool_recheck_wait"),
    )


def pytest_sessionfinish(session: pytest.Session) -> None:
    """Write the table of the report this session started."""
    if REPORT in session.config.stash:
        session.config.stash[REPORT].close()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item) -> None:
    """Tell the report which row the test that starts now owes."""
    client = client_of(item)
    if client is not None and writes_report(item.config):
        item.config.stash[REPORT].begin(client, row_of(item))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, Any, None]:
    """
    Give a test with a client the row it did not write itself.

    A fixture that failed, a skip or a failure raised before the test
    recorded anything, and a pass without a row would otherwise all
    read "not run" in the table. A phase that fails after a row that
    does not say so, as when closing the client raises once `DROPPED`
    was written, or a teardown fails, would read as that row alone.
    """
    outcome = yield
    phase: pytest.TestReport = outcome.get_result()
    client = client_of(item)
    if client is None or not writes_report(item.config):
        return
    report = item.config.stash[REPORT]
    if phase.failed:
        if report.last_outcome in FAILING_ROWS:
            return
        judged = call.excinfo is not None and call.excinfo.errisinstance(
            (AssertionError, pytest.fail.Exception)
        )
        named = FAILED if phase.when == "call" and judged else ERROR
    elif report.answered:
        return
    elif phase.skipped:
        named = SKIPPED
    elif phase.when == "call":
        named = PASSED
    else:
        return
    reason = None
    if call.excinfo is not None:
        reason = " ".join(call.excinfo.exconly().split())[:400]
    report.add(
        client=client,
        test=row_of(item),
        outcome=named,
        phase=phase.when,
        reason=reason,
    )


@pytest.fixture(scope="session")
def test_suite_name() -> str:
    """Name the hive suite."""
    return "eels/mempool"


@pytest.fixture(scope="session")
def test_suite_description() -> str:
    """Describe the hive suite."""
    return "EIP-8141 public mempool rules, observed as a devp2p peer."


@pytest.fixture(scope="function")
def test_case_description(request: pytest.FixtureRequest) -> str:
    """Describe a test to hive by its docstring."""
    return request.node.function.__doc__ or request.node.name


def cell(value: Any) -> str:
    """Return `value` as text that cannot break a table row."""
    return str(value).replace("|", "/").replace("\r", " ").replace("\n", " ")


class PoolReport:
    """
    The outcome of every test, written as it comes.

    `begin` names the row the running test owes, `answered` says
    whether a row for it was added since, and `last_outcome` what the
    last such row said.
    """

    def __init__(
        self,
        directory: Path,
        clients: Sequence[str],
        lane: str,
        recheck_wait: float,
    ) -> None:
        """Start an empty report in `directory` for a run of `clients`."""
        if not 0 <= recheck_wait < float("inf"):
            raise pytest.UsageError(
                f"--pool-recheck-wait is {recheck_wait}, not a number of "
                "seconds from zero up"
            )
        directory.mkdir(parents=True, exist_ok=True)
        self.directory = directory
        self.lane = lane
        self.recheck_wait = recheck_wait
        self.clients = list(clients)
        self.records: List[Dict[str, Any]] = []
        self.answered = False
        self.last_outcome: Optional[str] = None
        self._owed: Optional[Tuple[str, str]] = None
        self._lines = (directory / "results.jsonl").open("w")
        # The table of an earlier run must not pass for this one's.
        (directory / "table.md").unlink(missing_ok=True)

    def begin(self, client: str, test: str) -> None:
        """Note that a test starts which owes the row `test` of `client`."""
        self._owed = (client, test)
        self.answered = False
        self.last_outcome = None

    def add(self, **record: Any) -> None:
        """Record one outcome."""
        if (record.get("client"), record.get("test")) == self._owed:
            self.answered = True
            self.last_outcome = record.get("outcome")
        self.records.append(record)
        self._lines.write(json.dumps(record, default=str) + "\n")
        self._lines.flush()

    def close(self) -> None:
        """
        Write the table: one row per test, one column per client.

        A cell holds every outcome recorded for its test and client.
        """
        self._lines.close()
        clients = list(self.clients)
        rows: Dict[str, Dict[str, List[str]]] = {}
        for record in self.records:
            client = str(record.get("client", "no client"))
            if client not in clients:
                clients.append(client)
            by_client = rows.setdefault(str(record.get("test", "no test")), {})
            said = str(record.get("outcome", "no outcome"))
            if "seen" in record:
                said += f" ({record['seen']})"
            by_client.setdefault(client, []).append(cell(said))
        rulesets = sorted(
            {str(r["ruleset"]) for r in self.records if "ruleset" in r}
        )
        lines = [
            f"Submitted by: {self.lane}.",
            "Seconds given to re-check after a new head: "
            f"{self.recheck_wait}.",
            f"Rule sets of the fixtures: {', '.join(rulesets) or 'none'}.",
            "Not applied to the clients: the fixtures' pool `policy`, and "
            "the gas and blob gas their head used (the next block's fees "
            "may be lower).",
            "",
            "| test | " + " | ".join(cell(c) for c in clients) + " |",
            "|---|" + "---|" * len(clients),
        ]
        for test, by_client in rows.items():
            cells = [
                ", ".join(by_client.get(client, ["not run"]))
                for client in clients
            ]
            lines.append(f"| {cell(test)} | " + " | ".join(cells) + " |")
        (self.directory / "table.md").write_text("\n".join(lines) + "\n")


REPORT = pytest.StashKey[PoolReport]()
"""Where the session keeps its report."""


@pytest.fixture(scope="session")
def pool_report(request: pytest.FixtureRequest) -> PoolReport:
    """Return the report of this run."""
    if not writes_report(request.config):
        pytest.skip("a run that only sets fixtures up writes no report")
    return request.config.stash[REPORT]


@pytest.fixture
def row(
    request: pytest.FixtureRequest, client_type: ClientType
) -> Dict[str, Any]:
    """Return the start of this test's row: its client and its name."""
    return dict(client=client_type.name, test=row_of(request.node))


class PoolGroup:
    """Starts the clients of one type, each on a fixture's head."""

    def __init__(
        self,
        hive_test: HiveTest,
        client_type: ClientType,
        report: PoolReport,
    ) -> None:
        """Start nothing yet: each fixture gets a client of its own."""
        self.lane = report.lane
        self.recheck_wait = report.recheck_wait
        self.hive_test = hive_test
        self.client_type = client_type
        self.report = report
        self.started = 0

    def start(self, fixture: MempoolFixture) -> PoolClient:
        """
        Start a client whose genesis is the fixture's head and state.

        The client is warmed up first: a client may not announce what it
        takes in the first seconds after a peer connects.
        """
        fork = fixture.network
        chain_id = int(fixture.config.chain_id)
        warm_up, warm_up_accounts = warm_up_transactions(chain_id)
        canary = warm_up.pop()
        base = Alloc.merge(
            Alloc.model_validate(
                fixture.pre.model_dump(mode="json", by_alias=True)
            ),
            Alloc(warm_up_accounts),
            key_collision_mode=Alloc.KeyCollisionMode.ERROR,
        )
        alloc, genesis = build_genesis_header(fork, base)
        if int(fixture.head.number) != 0:
            raise ValueError(
                f"the fixture's head has number {fixture.head.number}: a "
                "client starts on a genesis"
            )
        # Everything the fixture says of its head but the gas it used.
        # The table says so, since the next block's fees can then be
        # below the fixture's.
        applied = {
            name: getattr(fixture.head, name)
            for name in type(fixture.head).model_fields
            if getattr(fixture.head, name) is not None
            and name not in HEAD_FIELDS_NOT_APPLIED
        }
        unknown = set(applied) - set(type(genesis).model_fields)
        if unknown:
            raise ValueError(f"a genesis header has no {sorted(unknown)}")
        genesis = genesis.copy(**applied)
        client = PoolClient(
            self.hive_test,
            self.client_type,
            fork,
            alloc,
            genesis,
            self.lane,
            chain_id,
            canary,
        )
        record: Dict[str, Any] = dict(
            client=self.client_type.name, test=f"warm_up_{self.started}"
        )
        try:
            took = client.warm_up(warm_up)
            record["outcome"] = (
                NEVER_ANNOUNCED if took is None else f"TOOK-{took}"
            )
        except OBSERVER_ERRORS as error:
            record["outcome"] = WARM_UP_ERROR
            record["error"] = f"{type(error).__name__}: {error}"[:400]
        except BaseException:
            client.close()
            raise
        self.report.add(**record)
        self.started += 1
        return client


@pytest.fixture(scope="module")
def pool_group(
    multi_test_hive_test: HiveTest,
    client_type: ClientType,
    pool_report: PoolReport,
) -> Generator[PoolGroup, None, None]:
    """Return what starts the clients of one type, one per fixture."""
    group = PoolGroup(
        multi_test_hive_test,
        client_type,
        pool_report,
    )
    yield group
