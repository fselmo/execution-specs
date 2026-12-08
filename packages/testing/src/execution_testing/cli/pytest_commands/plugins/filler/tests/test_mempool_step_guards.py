"""
Test the fill-time checks on a mempool test's steps that need the
execution specification's answer: what is still valid after a new head.
"""

import json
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
        Op,
        MempoolTestFiller,
        StaticRules,
        Submit,
        Transaction,
        TransactionException,
        Withdrawal,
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
        cheap = Transaction(
            sender=pre.fund_eoa(),
            to=to,
            max_fee_per_gas=15,
            max_priority_fee_per_gas=0,
        )
        rich = Transaction(
            sender=pre.fund_eoa(),
            to=to,
            max_fee_per_gas=20,
            max_priority_fee_per_gas=0,
        )
        burner = Transaction(
            sender=pre.fund_eoa(),
            # Loops until little gas is left, then stops.
            to=pre.deploy_contract(
                Op.JUMPDEST + Op.JUMPI(0, Op.GT(Op.GAS, 50_000)) + Op.STOP
            ),
            gas_limit=16_000_000,
            max_fee_per_gas=20,
            max_priority_fee_per_gas=0,
        )
        reverting = Transaction(
            sender=pre.fund_eoa(),
            to=pre.deploy_contract(Op.REVERT(0, 0)),
            gas_limit=100_000,
        )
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
            env=Environment(timestamp=HEAD + 12{env}),
            pre=pre,
            steps={steps},
            rules=["A_RULE"],
            mempool_ruleset="a-ruleset",
            mempool_static_rules=StaticRules(
                rules=frozenset(["A_RULE"]),
                decided=frozenset(),
                judge=lambda _: dict(),
            ),
        )
    """
)

POOLED = "Submit(txs=[first, control]), Expect(pending=[first, control]), "
REPLACED = "AdvanceHead(timestamp=HEAD + 12, txs=[same_nonce]), "
LATER = "AdvanceHead(timestamp=HEAD + 24, txs=[unrelated]), "
GONE = "Expect(pending=[control], not_pending=[first])"
KEPT = "Expect(pending=[control, first])"


def fill(
    pytester: pytest.Pytester, steps: str, env: str = ""
) -> pytest.RunResult:
    """Fill a single mempool test made of `steps`, in the block `env`."""
    module_dir = pytester.path / TEST_MODULE_DIR
    module_dir.mkdir(parents=True)
    module = module_dir / "test_dummy.py"
    module.write_text(
        MODULE_TEMPLATE.format(fork=FORK, steps=f"[{steps}]", env=env)
    )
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


FEE_OF_16 = ", base_fee_per_gas=16"
"""An empty block then lowers the base fee to 14."""


def test_a_head_sets_the_fees_of_the_block_after_it(
    pytester: pytest.Pytester,
) -> None:
    """A fee cap below the base fee is enough once an empty head lowers it."""
    late = (
        "Submit(txs=[rich]), Expect(pending=[rich]), "
        "AdvanceHead(timestamp=HEAD + 12), "
        "Submit(txs=[cheap]), Expect(pending=[rich, cheap])"
    )
    fill(pytester, late, FEE_OF_16).assert_outcomes(passed=1, failed=0)


def test_a_fee_cap_below_the_base_fee_is_refused_before_the_head(
    pytester: pytest.Pytester,
) -> None:
    """The same transaction is not valid in the first block."""
    early = "Submit(txs=[rich, cheap]), Expect(pending=[rich, cheap])"
    result = fill(pytester, early, FEE_OF_16)
    result.assert_outcomes(passed=0, failed=1)
    assert "(15 < 16)" in "\n".join(result.outlines + result.errlines)


def test_a_block_transaction_that_fails_is_refused(
    pytester: pytest.Pytester,
) -> None:
    """A block is in a test for what it changes: it has to change it."""
    result = fill(
        pytester,
        POOLED + "AdvanceHead(timestamp=HEAD + 12, txs=[reverting]), " + KEPT,
    )
    result.assert_outcomes(passed=0, failed=1)
    assert "does not succeed" in "\n".join(result.outlines + result.errlines)


def test_a_head_records_the_block_after_it(pytester: pytest.Pytester) -> None:
    """The fixture says what a pool validates against after each head."""
    two_heads = (
        "Submit(txs=[rich]), Expect(pending=[rich]), "
        "AdvanceHead(timestamp=HEAD + 40), "
        "AdvanceHead(timestamp=HEAD + 90), Expect(pending=[rich])"
    )
    fill(pytester, two_heads, FEE_OF_16).assert_outcomes(passed=1, failed=0)
    after = next_blocks(pytester)
    assert [
        (int(b["number"], 16), int(b["timestamp"], 16)) for b in after
    ] == [(2, 988 + 52), (3, 988 + 102)]
    # Each empty block lowers the base fee by an eighth.
    assert [int(b["baseFeePerGas"], 16) for b in after] == [14, 13]


def next_blocks(pytester: pytest.Pytester) -> list[dict[str, str]]:
    """Return the `nextBlock` of every head of the one fixture filled."""
    (path,) = [
        path
        for path in (pytester.path / "fixtures").rglob("*.json")
        if ".meta" not in path.parts
    ]
    (fixture,) = json.loads(path.read_text()).values()
    return [
        step["advanceHead"]["nextBlock"]
        for step in fixture["steps"]
        if "advanceHead" in step
    ]


def test_the_gas_a_head_used_sets_the_next_base_fee(
    pytester: pytest.Pytester,
) -> None:
    """A head that used gas lowers the base fee less than an empty one."""
    used = (
        "Submit(txs=[rich]), Expect(pending=[rich]), "
        "AdvanceHead(timestamp=HEAD + 12, txs=[burner]), "
        "Expect(pending=[rich])"
    )
    fill(pytester, used, FEE_OF_16).assert_outcomes(passed=1, failed=0)
    (after,) = next_blocks(pytester)
    # Empty, the head would leave 14.
    assert int(after["baseFeePerGas"], 16) == 15


def test_a_head_with_withdrawals_is_refused(pytester: pytest.Pytester) -> None:
    """The fixture could not tell a consumer of them."""
    result = fill(
        pytester,
        POOLED + "AdvanceHead(timestamp=HEAD + 12), " + KEPT,
        ", withdrawals=[Withdrawal(index=0, validator_index=0, "
        "address=0x10, amount=1)]",
    )
    result.assert_outcomes(passed=0, failed=1)
    assert "carries no withdrawals" in "\n".join(
        result.outlines + result.errlines
    )
