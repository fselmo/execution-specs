"""Tests of the mempool plugin's hooks, run by a real pytest."""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from .. import plugin

PLUGIN = "execution_testing.cli.pytest_commands.plugins.mempool.plugin"
HIVE_PLUGIN = (
    "execution_testing.cli.pytest_commands.plugins.pytest_hive.pytest_hive"
)

CONFTEST = """
from types import SimpleNamespace


def pytest_configure(config):
    config.hive_execution_clients = [
        SimpleNamespace(name="geth"),
        SimpleNamespace(name="besu"),
    ]
"""

MODULE = """
import pytest

SUITES = []


@pytest.fixture(scope="module")
def suite(client_type):
    SUITES.append(client_type.name)
    if client_type.name == "besu":
        raise RuntimeError("hive is gone")


@pytest.fixture
def case():
    raise RuntimeError("no test case")


@pytest.fixture
def unsound():
    assert False, "bad fixture"


@pytest.fixture
def unwilling():
    pytest.skip("not today")


@pytest.fixture
def leaky():
    yield
    raise RuntimeError("left running")


@pytest.mark.pool_row("writes")
def test_writes(suite, pool_report, row):
    pool_report.add(outcome="KEPT", **row)


@pytest.mark.pool_row("silent_pass")
def test_silent_pass(suite, client_type):
    pass


@pytest.mark.pool_row("fails")
def test_fails(suite, client_type):
    try:
        pytest.fail("judged")
    except Exception:
        pass


@pytest.mark.pool_row("asserts")
def test_asserts(suite, client_type):
    assert client_type is None, "wrong"


@pytest.mark.pool_row("crashes")
def test_crashes(suite, client_type):
    raise RuntimeError("rpc")


@pytest.mark.pool_row("skips")
def test_skips(suite, client_type):
    try:
        pytest.skip("nothing enforced")
    except Exception:
        pass


@pytest.mark.pool_row("case_error")
def test_case_error(suite, case, client_type):
    pass


@pytest.mark.pool_row("unsound")
def test_unsound(suite, unsound, client_type):
    pass


@pytest.mark.pool_row("unwilling")
def test_unwilling(suite, unwilling, client_type):
    pass


@pytest.mark.pool_row("row_then_fail")
def test_row_then_fail(suite, pool_report, row):
    pool_report.add(outcome="OVER-LIMIT", **row)
    assert False, "late"


@pytest.mark.pool_row("row_then_skip")
def test_row_then_skip(suite, pool_report, row):
    pool_report.add(outcome="STRICTER", **row)
    pytest.skip("stricter")


@pytest.mark.pool_row("other_row_then_crash")
def test_other_row_then_crash(suite, pool_report, row):
    pool_report.add(client=row["client"], test="warm_up_0", outcome="TOOK-1")
    pool_report.add(client="reth", test=row["test"], outcome="KEPT")
    raise RuntimeError("after the warm-up")


@pytest.mark.pool_row("leaky_with_row")
def test_leaky_with_row(suite, leaky, pool_report, row):
    pool_report.add(outcome="KEPT", **row)


@pytest.mark.pool_row("leaky_crash")
def test_leaky_crash(suite, leaky, client_type):
    raise RuntimeError("rpc")


def test_without_a_client():
    pytest.skip("no row is owed")


def test_one_suite_per_client():
    assert SUITES == ["geth", "besu"]
"""

GETH_ROWS: List[Tuple[str, str, Any, Any]] = [
    ("writes", "KEPT", None, None),
    ("silent_pass", "PASSED", "call", None),
    ("fails", "FAILED", "call", "Failed: judged"),
    (
        "asserts",
        "FAILED",
        "call",
        "AssertionError: wrong assert namespace(name='geth') is None",
    ),
    ("crashes", "ERROR", "call", "RuntimeError: rpc"),
    ("skips", "SKIPPED", "call", "Skipped: nothing enforced"),
    ("case_error", "ERROR", "setup", "RuntimeError: no test case"),
    # Only the test's own judgment is a failure; a fixture's is an error.
    ("unsound", "ERROR", "setup", "AssertionError: bad fixture assert False"),
    ("unwilling", "SKIPPED", "setup", "Skipped: not today"),
    ("row_then_fail", "OVER-LIMIT", None, None),
    ("row_then_skip", "STRICTER", None, None),
    ("warm_up_0", "TOOK-1", None, None),
    (
        "other_row_then_crash",
        "ERROR",
        "call",
        "RuntimeError: after the warm-up",
    ),
    ("leaky_with_row", "KEPT", None, None),
    ("leaky_with_row", "ERROR", "teardown", "RuntimeError: left running"),
    ("leaky_crash", "ERROR", "call", "RuntimeError: rpc"),
]


def run(
    pytester: pytest.Pytester,
    module: str,
    *args: str,
    subprocess: bool = False,
    conftest: str = CONFTEST,
) -> pytest.RunResult:
    """Run `module` under the plugin with two stand-in clients."""
    pytester.makeconftest(conftest)
    pytester.makepyfile(test_rows=module)
    args = ("-p", PLUGIN, "--pool-report", "report", *args)
    if subprocess:
        return pytester.runpytest_subprocess(*args)
    return pytester.runpytest(*args)


def rows(pytester: pytest.Pytester) -> List[Dict[str, Any]]:
    """Return the rows the run wrote."""
    lines = (pytester.path / "report" / "results.jsonl").read_text()
    return [json.loads(line) for line in lines.splitlines()]


def table(pytester: pytest.Pytester) -> List[str]:
    """Return the table the run wrote, from its header row on."""
    lines = (pytester.path / "report" / "table.md").read_text().splitlines()
    return lines[lines.index("") + 1 :]


def test_every_test_with_a_client_leaves_a_row(
    pytester: pytest.Pytester,
) -> None:
    """A test gets a row however it ends, and only if it wrote none."""
    result = run(pytester, MODULE)
    result.assert_outcomes(passed=4, failed=6, skipped=4, errors=18)
    written = rows(pytester)
    geth = [
        (r["test"], r["outcome"], r.get("phase"), r.get("reason"))
        for r in written
        if r["client"] == "geth"
    ]
    assert geth == GETH_ROWS
    # A fixture of the module that fails leaves a row for each test.
    besu = [r for r in written if r["client"] == "besu"]
    assert sorted(r["test"] for r in besu) == sorted(
        name for name in {n for n, *_ in GETH_ROWS} if name != "warm_up_0"
    )
    assert {(r["outcome"], r["phase"], r["reason"]) for r in besu} == {
        ("ERROR", "setup", "RuntimeError: hive is gone")
    }
    assert [r for r in written if r["client"] == "reth"] == [
        dict(client="reth", test="other_row_then_crash", outcome="KEPT")
    ]
    lines = table(pytester)
    assert lines[0] == "| test | geth | besu | reth |"
    assert "| crashes | ERROR | ERROR | not run |" in lines
    assert "| unwilling | SKIPPED | ERROR | not run |" in lines
    assert "| leaky_with_row | KEPT, ERROR | ERROR | not run |" in lines
    assert len(lines) == 2 + len({name for name, *_ in GETH_ROWS})


FAILING_OUTCOMES = [
    "ERROR",
    "FAILED",
    "INCONCLUSIVE",
    "ANNOUNCED-FORBIDDEN",
    "SERVED-FORBIDDEN",
    "TWIN-UNSEEN",
    "OVER-LIMIT",
]

AFTER_A_ROW = """
import pytest


@pytest.fixture
def leaky():
    yield
    raise RuntimeError("left running")


@pytest.fixture
def writing(pool_report, row):
    pool_report.add(outcome="KEPT", **row)
    raise RuntimeError("no client")


@pytest.mark.pool_row("close_fails")
def test_close_fails(pool_report, row):
    try:
        pool_report.add(outcome="DROPPED", **row)
    finally:
        raise OSError("close")


@pytest.mark.pool_row("fixture_fails")
def test_fixture_fails(writing):
    pass


@pytest.mark.pool_row("leaky_pass")
def test_leaky_pass(leaky, client_type):
    pass


@pytest.mark.pool_row("judged_after")
def test_judged_after(pool_report, row):
    pool_report.add(outcome="KEPT", **row)
    assert False, "not kept after all"


@pytest.mark.pool_row("other_rows")
def test_other_rows(pool_report, row):
    pool_report.add(outcome="KEPT", **row)
    pool_report.add(
        client=row["client"], test="warm_up_0", outcome="OVER-LIMIT"
    )
    raise RuntimeError("rpc")


@pytest.mark.pool_row("skip_after")
def test_skip_after(leaky, pool_report, row):
    pool_report.add(outcome="EVICTED-VALID", **row)
    pytest.skip("stricter")


@pytest.mark.parametrize(
    "outcome",
    [
        pytest.param(outcome, marks=pytest.mark.pool_row(outcome.lower()))
        for outcome in OUTCOMES
    ],
)
def test_failing_row(leaky, pool_report, row, outcome):
    try:
        pool_report.add(outcome=outcome, **row)
        pytest.fail(outcome)
    finally:
        raise OSError("close")
"""


def test_a_failure_after_a_row_that_hides_it_gets_a_row(
    pytester: pytest.Pytester,
) -> None:
    """A phase that fails after a row is in the table, once."""
    assert set(FAILING_OUTCOMES) == plugin.FAILING_ROWS
    module = AFTER_A_ROW.replace("OUTCOMES", repr(FAILING_OUTCOMES))
    result = run(pytester, module)
    count = len(FAILING_OUTCOMES)
    result.assert_outcomes(
        passed=2, failed=6 + 2 * count, skipped=2, errors=6 + 2 * count
    )
    geth = [
        (r["test"], r["outcome"], r.get("phase"), r.get("reason"))
        for r in rows(pytester)
        if r["client"] == "geth"
    ]
    left = ("ERROR", "teardown", "RuntimeError: left running")
    assert geth == [
        ("close_fails", "DROPPED", None, None),
        ("close_fails", "ERROR", "call", "OSError: close"),
        ("fixture_fails", "KEPT", None, None),
        ("fixture_fails", "ERROR", "setup", "RuntimeError: no client"),
        ("leaky_pass", "PASSED", "call", None),
        ("leaky_pass", *left),
        ("judged_after", "KEPT", None, None),
        (
            "judged_after",
            "FAILED",
            "call",
            "AssertionError: not kept after all assert False",
        ),
        # A failing row of another test does not stand in for this one.
        ("other_rows", "KEPT", None, None),
        ("warm_up_0", "OVER-LIMIT", None, None),
        ("other_rows", "ERROR", "call", "RuntimeError: rpc"),
        ("skip_after", "EVICTED-VALID", None, None),
        ("skip_after", *left),
        # A row that says the test failed is not said twice.
        *(
            (outcome.lower(), outcome, None, None)
            for outcome in FAILING_OUTCOMES
        ),
    ]
    assert "| close_fails | DROPPED, ERROR | DROPPED, ERROR |" in table(
        pytester
    )


WRITES = """
import pytest


@pytest.mark.pool_row("writes")
def test_writes(pool_report, row):
    pool_report.add(outcome="KEPT", **row)
"""


def earlier_report(pytester: pytest.Pytester) -> Path:
    """Leave the report of an earlier run behind and return where."""
    report = pytester.path / "report"
    report.mkdir()
    for name in ("table.md", "results.jsonl"):
        (report / name).write_text("old\n")
    return report


@pytest.mark.parametrize(
    "args",
    [
        ["--co"],
        ["--help"],
        ["--version"],
        ["--markers"],
        ["--fixtures"],
        ["--fixtures-per-test"],
        ["--setup-plan"],
        ["--setup-only"],
        ["--cache-show"],
    ],
)
def test_a_run_of_no_test_keeps_an_earlier_report(
    pytester: pytest.Pytester, args: List[str]
) -> None:
    """A run in which no test body can run touches no earlier report."""
    report = earlier_report(pytester)
    result = run(pytester, WRITES, *args)
    assert result.ret == 0
    assert (report / "table.md").read_text() == "old\n"
    assert (report / "results.jsonl").read_text() == "old\n"
    if args == ["--setup-only"]:
        # The report is a fixture that has nothing to return.
        result.assert_outcomes(skipped=2)


@pytest.mark.parametrize(
    "args,message",
    [
        (["-n", "2"], "*the mempool tests run in one process*"),
        (
            ["-p", HIVE_PLUGIN],
            "*The HIVE_SIMULATOR environment variable is not set.*",
        ),
    ],
)
def test_a_refused_run_leaves_no_earlier_table(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    args: List[str],
    message: str,
) -> None:
    """A run refused before it starts does not pass for an earlier one."""
    monkeypatch.delenv("HIVE_SIMULATOR", raising=False)
    report = earlier_report(pytester)
    result = run(pytester, WRITES, *args)
    assert result.ret != 0
    result.stderr.fnmatch_lines([message])
    assert not (report / "table.md").exists()


@pytest.mark.parametrize("args,ret", [(["-k", "no_such_test"], 5), ([], 0)])
def test_a_run_starts_without_an_earlier_table(
    pytester: pytest.Pytester, args: List[str], ret: int
) -> None:
    """A run that could add rows clears the rows of an earlier one."""
    earlier_report(pytester)
    result = run(pytester, WRITES, *args)
    assert result.ret == ret
    kept = [] if args else ["| writes | KEPT | KEPT |"]
    assert (
        table(pytester) == ["| test | geth | besu |", "|---|---|---|"] + kept
    )
    assert len(rows(pytester)) == len(kept) * 2


def test_a_client_test_must_name_its_row(pytester: pytest.Pytester) -> None:
    """A test with a client and no row to write to is refused."""
    module = """
import pytest


@pytest.mark.pool_row("writes")
def test_writes(pool_report, row):
    pool_report.add(outcome="KEPT", **row)


def test_nameless(client_type):
    pass
"""
    result = run(pytester, module)
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*test_nameless*names no table row*"])
    # Refused when collected, before any test ran.
    assert rows(pytester) == []


@pytest.mark.parametrize(
    "args",
    [["-n", "2"], ["--dist", "load", "--tx", "2*popen"], ["-d", "--tx=popen"]],
)
def test_a_run_in_more_than_one_process_is_refused(
    pytester: pytest.Pytester, args: List[str]
) -> None:
    """Workers are refused however xdist was asked for them."""
    module = """
import pytest


@pytest.mark.pool_row("writes")
def test_writes(pool_report, row):
    pool_report.add(outcome="KEPT", **row)
"""
    result = run(pytester, module, *args)
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*the mempool tests run in one process*"])
    assert not (pytester.path / "report").exists()


SAME_ROW = """
import pytest


@pytest.mark.pool_row("drop")
def test_first(client_type):
    pass


@pytest.mark.pool_row("drop")
def test_second(client_type):
    pass
"""

SHARED_BY_ONE_TEST = """
import pytest


@pytest.mark.pool_row("drop")
@pytest.mark.parametrize("eoa", [False, True])
def test_variants(client_type, eoa):
    pass
"""


@pytest.mark.parametrize(
    "module,message",
    [
        (
            SAME_ROW,
            "*test_first?geth? and *test_second?geth? would both write "
            "the row 'drop'*",
        ),
    ],
)
def test_a_row_has_one_writer(
    pytester: pytest.Pytester, module: str, message: str
) -> None:
    """Two tests that would write one row of a client are refused."""
    result = run(pytester, module)
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines([message])
    assert rows(pytester) == []


def test_one_test_may_write_a_row_more_than_once(
    pytester: pytest.Pytester,
) -> None:
    """The variants of one test are not two writers."""
    result = run(pytester, SHARED_BY_ONE_TEST)
    result.assert_outcomes(passed=4)


def test_a_row_is_one_of_a_client(pytester: pytest.Pytester) -> None:
    """Two tests are two writers only where both run for one client."""
    selected = "test_first and geth or test_second and besu"
    result = run(pytester, SAME_ROW, "-k", selected)
    result.assert_outcomes(passed=2, deselected=2)


@pytest.mark.parametrize("args,refused", [([], True), (["--co"], False)])
def test_a_run_without_a_client_is_refused(
    pytester: pytest.Pytester, args: List[str], refused: bool
) -> None:
    """No client is not a run in which every test was skipped."""
    conftest = CONFTEST.replace('SimpleNamespace(name="geth"),', "")
    conftest = conftest.replace('SimpleNamespace(name="besu"),', "")
    assert "name=" not in conftest
    result = run(pytester, WRITES, *args, conftest=conftest)
    if refused:
        assert result.ret == pytest.ExitCode.USAGE_ERROR
        result.stderr.fnmatch_lines(
            ["*hive offers no execution client to test*"]
        )
    else:
        assert result.ret == pytest.ExitCode.OK


def test_the_table_is_written_when_the_run_is_interrupted(
    pytester: pytest.Pytester, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rows written before the run was cut short reach the table."""
    module = """
import pytest


@pytest.mark.pool_row("writes")
def test_writes(pool_report, row):
    pool_report.add(outcome="KEPT", **row)
    if row["client"] == "besu":
        raise KeyboardInterrupt
"""
    # In its own process: pytester passes an interrupt on to this run.
    result = run(pytester, module, subprocess=True)
    capsys.readouterr()
    assert result.ret == pytest.ExitCode.INTERRUPTED
    assert table(pytester)[2:] == ["| writes | KEPT | KEPT |"]
