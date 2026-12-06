"""
Test the fill-time checks on a mempool test's steps that need the
execution specification's answer: what is still valid after a new head.
"""

import textwrap

import pytest

FORK = "Bogota"

# `mempool_test` is only offered under tests/mempool.
TEST_MODULE_DIR = "tests/mempool/bogota/dummy_test_module"

MODULE_TEMPLATE = textwrap.dedent(
    """\
    import pytest

    from execution_testing import (
        AdvanceHead,
        Alloc,
        Environment,
        Expect,
        MempoolTestFiller,
        Submit,
        Transaction,
        TransactionException,
    )

    HEAD = 988


    @pytest.mark.valid_at("{fork}")
    def test_case(mempool_test: MempoolTestFiller, pre: Alloc) -> None:
        to = pre.fund_eoa(amount=1)
        sender = pre.fund_eoa()
        first = Transaction(sender=sender, nonce=0, to=to, value=1)
        same_nonce = Transaction(sender=sender, nonce=0, to=to, value=2)
        next_nonce = Transaction(sender=sender, nonce=1, to=to)
        control = Transaction(sender=pre.fund_eoa(), to=to)
        unrelated = Transaction(sender=pre.fund_eoa(), to=to)
        ahead = Transaction(sender=pre.fund_eoa(), nonce=5, to=to)
        stale = Transaction(
            sender=sender,
            nonce=0,
            to=to,
            value=3,
            error=TransactionException.NONCE_MISMATCH_TOO_LOW,
        )
        stale_for_another_reason = Transaction(
            sender=sender,
            nonce=0,
            to=to,
            value=4,
            error=TransactionException.INSUFFICIENT_ACCOUNT_FUNDS,
        )
        mempool_test(
            env=Environment(timestamp=HEAD + 12),
            pre=pre,
            steps={steps},
            rules=["A_RULE"],
            mempool_ruleset="a-ruleset",
        )
    """
)

POOLED = "Submit(txs=[first, control]), Expect(pending=[first, control]), "
REPLACED = "AdvanceHead(timestamp=HEAD + 12, txs=[same_nonce]), "
LATER = "AdvanceHead(timestamp=HEAD + 24, txs=[unrelated]), "
GONE = "Expect(pending=[control], not_pending=[first])"
KEPT = "Expect(pending=[control, first])"


def fill(pytester: pytest.Pytester, steps: str) -> pytest.RunResult:
    """Fill a single mempool test made of `steps`."""
    module_dir = pytester.path / TEST_MODULE_DIR
    module_dir.mkdir(parents=True)
    module = module_dir / "test_dummy.py"
    module.write_text(MODULE_TEMPLATE.format(fork=FORK, steps=f"[{steps}]"))
    pytester.copy_example(
        name="src/execution_testing/cli/pytest_commands/pytest_ini_files/pytest-fill.ini"
    )
    return pytester.runpytest(
        "-c",
        "pytest-fill.ini",
        "--fork",
        FORK,
        "--no-html",
        "--output",
        "fixtures",
        str(module.relative_to(pytester.path)),
    )


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param(POOLED + REPLACED + GONE, id="invalidated_by_the_block"),
        pytest.param(
            POOLED + REPLACED + LATER + GONE,
            id="invalidated_by_an_earlier_block",
        ),
        pytest.param(
            POOLED + "AdvanceHead(timestamp=HEAD + 12), " + KEPT,
            id="untouched_by_an_empty_head",
        ),
        pytest.param(
            "Submit(txs=[control]), Expect(pending=[control]), "
            "AdvanceHead(timestamp=HEAD + 12, txs=[first]), "
            "Submit(txs=[next_nonce]), "
            "Expect(pending=[control, next_nonce])",
            id="submitted_after_the_block_it_builds_on",
        ),
        pytest.param(
            "Submit(txs=[control]), Expect(pending=[control]), "
            "AdvanceHead(timestamp=HEAD + 12, txs=[first]), "
            "Submit(txs=[stale]), "
            "Expect(pending=[control], not_pending=[stale])",
            id="submitted_late_with_the_error_it_meets",
        ),
    ],
)
def test_steps_the_specification_agrees_with(
    pytester: pytest.Pytester, steps: str
) -> None:
    """Expectations the execution specification confirms fill."""
    fill(pytester, steps).assert_outcomes(passed=1, failed=0)


@pytest.mark.parametrize(
    "steps,message",
    [
        pytest.param(
            POOLED + REPLACED + KEPT,
            "expected pending is invalid after the new head",
            id="pending_but_invalidated_by_the_block",
        ),
        pytest.param(
            POOLED + REPLACED + LATER + KEPT,
            "expected pending is invalid after the new head",
            id="pending_but_invalidated_by_an_earlier_block",
        ),
        pytest.param(
            POOLED + "AdvanceHead(timestamp=HEAD + 12), " + GONE,
            "expected gone is still valid after the new head",
            id="gone_but_untouched_by_an_empty_head",
        ),
        pytest.param(
            POOLED
            + "AdvanceHead(timestamp=HEAD + 12, txs=[unrelated]), "
            + GONE,
            "expected gone is still valid after the new head",
            id="gone_but_untouched_by_the_block",
        ),
        pytest.param(
            POOLED + "AdvanceHead(timestamp=HEAD + 12, txs=[ahead]), " + KEPT,
            "a new head's block is itself invalid",
            id="block_transaction_invalid",
        ),
        pytest.param(
            "Submit(txs=[control]), Expect(pending=[control]), "
            "AdvanceHead(timestamp=HEAD + 12, txs=[first]), "
            "Submit(txs=[same_nonce]), "
            "Expect(pending=[control, same_nonce])",
            "nonce too low",
            id="submitted_after_the_block_that_spent_its_nonce",
        ),
        pytest.param(
            "Submit(txs=[control]), Expect(pending=[control]), "
            "AdvanceHead(timestamp=HEAD + 12, txs=[first]), "
            "Submit(txs=[stale_for_another_reason]), "
            "Expect(pending=[control], "
            "not_pending=[stale_for_another_reason])",
            "INSUFFICIENT_ACCOUNT_FUNDS",
            id="submitted_late_with_the_wrong_error",
        ),
    ],
)
def test_steps_the_specification_refuses(
    pytester: pytest.Pytester, steps: str, message: str
) -> None:
    """An expectation the execution specification contradicts does not fill."""
    result = fill(pytester, steps)
    result.assert_outcomes(passed=0, failed=1)
    assert message in "\n".join(result.outlines + result.errlines)
