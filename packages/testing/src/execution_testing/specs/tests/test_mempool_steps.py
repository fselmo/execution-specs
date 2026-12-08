"""Test what the fill makes of a mempool test written as steps."""

from typing import Any, Callable, List, Set

import pytest

from execution_testing.base_types import Hash
from execution_testing.exceptions import TransactionException
from execution_testing.fixtures.mempool import (
    FixtureExpect,
    FixtureHead,
    FixtureNextBlock,
    FixturePendingLimit,
    FixtureStep,
    MempoolFixture,
)
from execution_testing.fixtures.state import FixtureConfig
from execution_testing.forks import Bogota
from execution_testing.test_types import (
    EOA,
    Alloc,
    Environment,
    Transaction,
)

from ..mempool import AdvanceHead, Expect, MempoolTest, StaticRules, Submit

HEAD = 988
ENV = Environment(timestamp=HEAD + 12)


NO_STATIC_RULES = StaticRules(
    rules=frozenset({"A_RULE"}), decided=frozenset(), judge=lambda _: {}
)


def transaction(key: int, **fields: Any) -> Transaction:
    """Return a transfer from an account of its own."""
    return Transaction(
        sender=EOA(key=key, nonce=0), to=0x10, gas_limit=21_000, **fields
    )


@pytest.fixture
def spec(monkeypatch: pytest.MonkeyPatch) -> Any:
    """
    Stand in for the execution specification: record what it is asked,
    and reject after a new head the transactions named in `invalid`.

    A state is the number of blocks run so far.
    """
    asked: Any = type("Asked", (), {})()
    asked.alone = []
    asked.checked = []
    asked.after = []
    asked.mined = []
    asked.invalid = set()

    def alone(
        self: Any, t8n: Any, tx: Any, fork: Any, env: Any, state: Any
    ) -> None:
        del self, t8n, fork
        when = int(env.timestamp)
        blocks = state if isinstance(state, int) else 0
        asked.alone.append(tx.hash)
        asked.checked.append((blocks, tx.hash, when))
        if blocks and (tx.hash in asked.invalid) != (tx.error is not None):
            raise AssertionError("the specification disagrees about its error")

    def rejected(
        self: Any, t8n: Any, tx: Any, fork: Any, env: Any, state: Any
    ) -> bool:
        del self, t8n, fork
        when = int(env.timestamp)
        asked.after.append((state, tx.hash, when))
        return tx.hash in asked.invalid or (tx.hash, when) in asked.invalid

    def mine(
        self: Any, t8n: Any, txs: Any, fork: Any, env: Any, state: Any
    ) -> Any:
        del self, t8n, fork
        blocks = state if isinstance(state, int) else 0
        asked.mined.append(([tx.hash for tx in txs], int(env.timestamp)))
        return blocks + 1, env.copy(
            number=int(env.number) + 1, timestamp=int(env.timestamp) + 12
        )

    monkeypatch.setattr(MempoolTest, "_check_against_spec", alone)
    monkeypatch.setattr(MempoolTest, "_rejected", rejected)
    monkeypatch.setattr(MempoolTest, "_mine", mine)
    return asked


def filled(steps: List[Any]) -> List[FixtureStep]:
    """Return the fixture's steps for a test made of `steps`."""
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc(),
        steps=steps,
        rules=["A_RULE"],
        mempool_static_rules=NO_STATIC_RULES,
    )
    no_t8n: Any = None
    return test._fixture_steps(no_t8n, Bogota, ENV, Alloc())


def hash_of(steps: List[FixtureStep], step: int, index: int) -> Hash:
    """Return the hash of a transaction a submit step of the fixture holds."""
    submit = steps[step].submit
    assert submit is not None
    return submit[index].keccak256()


def test_steps_are_written_as_given(spec: Any) -> None:
    """Each step keeps its order, its transactions and its expectation."""
    a, b, c, d, e = (transaction(key) for key in (1, 2, 3, 4, 5))
    steps = filled(
        [
            Submit(txs=[a, b, c, e]),
            Expect(pending=[c], not_pending=[a], at_most=[(1, [b, e])]),
            AdvanceHead(timestamp=HEAD + 12, txs=[d]),
            Expect(pending=[c]),
        ]
    )
    assert [
        "submit" if s.submit else "head" if s.advance_head else "expect"
        for s in steps
    ] == ["submit", "expect", "head", "expect"]
    ha, hb, hc, he = (hash_of(steps, 0, i) for i in range(4))
    assert len({ha, hb, hc, he}) == 4 and spec.alone == [ha, hb, hc, he]
    first = steps[1].expect
    assert isinstance(first, FixtureExpect)
    assert (first.pending, first.not_pending) == ([hc], [ha])
    (limit,) = first.limits
    assert (limit.transactions, int(limit.max_pending)) == ([hb, he], 1)
    head = steps[2].advance_head
    assert head is not None and int(head.timestamp) == HEAD + 12
    assert len(head.transactions) == 1
    last = steps[3].expect
    assert last is not None and last.pending == [hc]


def test_the_specification_is_asked_after_every_head(spec: Any) -> None:
    """
    After a head the specification judges each expectation: on the
    state the blocks so far left, in the block that follows the new head.
    """
    a, b, x, y = (transaction(key) for key in (1, 2, 3, 4))
    steps = [
        Submit(txs=[a, b]),
        Expect(pending=[a, b]),
        AdvanceHead(timestamp=HEAD + 12, txs=[x]),
        Expect(pending=[a, b]),
        AdvanceHead(timestamp=HEAD + 100, txs=[y]),
        Expect(pending=[b], not_pending=[a]),
    ]
    with pytest.raises(AssertionError, match="still valid after the new head"):
        filled(steps)
    # Each block is run once, in order, at its own time.
    assert [(len(txs), when) for txs, when in spec.mined] == [
        (1, HEAD + 12),
        (1, HEAD + 100),
    ]
    assert {(asked[0], asked[2]) for asked in spec.after} == {
        (1, HEAD + 24),
        (2, HEAD + 112),
    }
    # Said to be rejected, the same test fills.
    spec.invalid = {(spec.after[-1][1], HEAD + 112)}
    spec.after.clear()
    assert len(filled(steps)) == 6


def test_a_head_without_transactions_is_judged_too(spec: Any) -> None:
    """Time alone can end a transaction: an empty head is still asked."""
    a, b = transaction(1), transaction(2)
    with pytest.raises(AssertionError, match="still valid after the new head"):
        filled(
            [
                Submit(txs=[a, b]),
                Expect(pending=[a, b]),
                AdvanceHead(timestamp=HEAD + 500),
                Expect(pending=[b], not_pending=[a]),
            ]
        )
    assert spec.mined == [([], HEAD + 500)]
    assert {(asked[0], asked[2]) for asked in spec.after} == {(1, HEAD + 512)}


def test_a_pending_transaction_must_survive_the_head(spec: Any) -> None:
    """A transaction the specification rejects cannot be expected pending."""
    a, b = transaction(1), transaction(2)
    steps = [
        Submit(txs=[a, b]),
        Expect(pending=[a, b]),
        AdvanceHead(timestamp=HEAD + 12),
        Expect(pending=[a, b]),
    ]
    filled(steps)
    spec.invalid = {spec.after[0][1]}
    with pytest.raises(AssertionError, match="invalid after the new head"):
        filled(
            [
                Submit(txs=[a, b]),
                Expect(pending=[a, b]),
                AdvanceHead(timestamp=HEAD + 12),
                Expect(pending=[a, b]),
            ]
        )


def refused(build: Callable[[], List[Any]], message: str) -> None:
    """Assert that the fill refuses the steps `build` returns."""
    with pytest.raises((AssertionError, ValueError), match=message):
        filled(build())


def test_shapes_the_fill_refuses(spec: Any) -> None:
    """A test no consumer could judge does not fill."""
    del spec
    a, b, c = transaction(1), transaction(2), transaction(3)
    same = transaction(1)
    cases: List[Any] = [
        (lambda: [Submit(txs=[a]), Expect(pending=[b])], "no earlier step"),
        (lambda: [Submit(txs=[a, a]), Expect(pending=[a])], "submitted once"),
        (
            lambda: [Submit(txs=[a, same]), Expect(pending=[a])],
            "submitted once",
        ),
        (
            lambda: [Submit(txs=[a]), Expect(not_pending=[a])],
            "needs a pending control",
        ),
        (
            lambda: [Submit(txs=[a, b]), Expect(at_most=[(1, [a, b])])],
            "needs a pending control",
        ),
        (lambda: [Submit(txs=[a]), Expect()], "names a transaction"),
        (
            lambda: [Submit(txs=[a]), Expect(pending=[a]), Submit(txs=[b])],
            "last step",
        ),
        (lambda: [Submit(txs=[])], "holds a transaction"),
        (
            lambda: [Submit(txs=[a]), Expect(pending=[a], not_pending=[a])],
            "not both",
        ),
        (
            lambda: [
                Submit(txs=[a, b]),
                Expect(pending=[a], at_most=[(1, [a, b])]),
            ],
            "not both",
        ),
        (
            lambda: [
                Submit(txs=[a, b, c]),
                Expect(pending=[c], at_most=[(2, [a, b])]),
            ],
            "bounds nothing",
        ),
        (
            lambda: [
                Submit(txs=[a, b, c]),
                Expect(pending=[c], at_most=[(0, [a, b])]),
            ],
            "bounds nothing",
        ),
        (
            lambda: [
                Submit(txs=[a, b, c]),
                Expect(pending=[c]),
                AdvanceHead(timestamp=HEAD + 12, txs=[a]),
                Expect(pending=[c], at_most=[(1, [a, b])]),
            ],
            "no transaction a block took",
        ),
        (
            lambda: [
                Submit(txs=[a, b]),
                AdvanceHead(timestamp=HEAD + 12, txs=[c]),
                Expect(pending=[b], not_pending=[c]),
            ],
            "no earlier step",
        ),
        (
            lambda: [
                Submit(txs=[a, b]),
                AdvanceHead(timestamp=HEAD + 12, txs=[a]),
                Expect(pending=[a, b]),
            ],
            "no longer pending",
        ),
        (
            lambda: [
                Submit(txs=[a]),
                AdvanceHead(timestamp=HEAD),
                Expect(pending=[a]),
            ],
            "stamped after",
        ),
        (
            lambda: [
                Submit(txs=[a]),
                AdvanceHead(timestamp=HEAD + 24),
                AdvanceHead(timestamp=HEAD + 12),
                Expect(pending=[a]),
            ],
            "stamped after",
        ),
        (
            lambda: [
                Submit(txs=[a, b]),
                AdvanceHead(timestamp=HEAD + 12, txs=[c]),
                AdvanceHead(timestamp=HEAD + 24, txs=[c]),
                Expect(pending=[a, b]),
            ],
            "in one block",
        ),
    ]
    for build, message in cases:
        refused(build, message)


def test_a_pending_transaction_carries_no_error(spec: Any) -> None:
    """A transaction said to be invalid cannot be expected pending."""
    del spec
    bad = transaction(1, error=TransactionException.NONCE_MISMATCH_TOO_HIGH)
    refused(
        lambda: [Submit(txs=[bad]), Expect(pending=[bad])], "must be valid"
    )


def test_a_mined_transaction_may_be_expected_gone(spec: Any) -> None:
    """What a block took is gone, with nothing to ask the specification."""
    a, b = transaction(1), transaction(2)
    steps = filled(
        [
            Submit(txs=[a, b]),
            Expect(pending=[a, b]),
            AdvanceHead(timestamp=HEAD + 12, txs=[a]),
            Expect(pending=[b], not_pending=[a]),
        ]
    )
    assert len(steps) == 4
    asked: Set[Hash] = {entry[1] for entry in spec.after}
    assert asked == {hash_of(steps, 0, 1)}


@pytest.mark.parametrize(
    "kwargs,message",
    [
        (dict(), "give `tx` and `broadcast`, or `steps`"),
        (dict(tx=transaction(1)), "give `tx` and `broadcast`, or `steps`"),
        (
            dict(tx=transaction(1), broadcast=True, steps=[Expect()]),
            "`steps` replaces",
        ),
        (dict(broadcast=True, steps=[Expect()]), "`steps` replaces"),
    ],
)
def test_a_test_is_one_transaction_or_steps(kwargs: Any, message: str) -> None:
    """A test gives one transaction and its outcome, or steps, never both."""
    with pytest.raises(ValueError, match=message):
        MempoolTest(fork=Bogota, pre=Alloc(), rules=["A_RULE"], **kwargs)


def test_a_test_with_steps_names_its_rules(spec: Any) -> None:
    """Steps without a rule do not fill."""
    del spec
    a = transaction(1)
    test = MempoolTest(
        fork=Bogota, pre=Alloc(), steps=[Submit(txs=[a]), Expect(pending=[a])]
    )
    no_t8n: Any = None
    with pytest.raises(AssertionError, match="names the rules"):
        test._fixture_steps(no_t8n, Bogota, ENV, Alloc())


def test_a_fixture_step_is_one_action() -> None:
    """A consumer is not handed a step it cannot read."""
    with pytest.raises(ValueError, match="exactly one action"):
        FixtureStep()
    with pytest.raises(ValueError, match="exactly one action"):
        FixtureStep(submit=[b"\x01"], expect=FixtureExpect(pending=[Hash(1)]))
    with pytest.raises(ValueError, match="needs a pending control"):
        FixtureExpect(not_pending=[Hash(1)])
    with pytest.raises(ValueError, match="needs a pending control"):
        FixtureExpect(
            limits=[
                FixturePendingLimit(
                    transactions=[Hash(1), Hash(2)], max_pending=1
                )
            ]
        )
    for allowed in (0, 2):
        with pytest.raises(ValueError, match="at least one and below"):
            FixturePendingLimit(
                transactions=[Hash(1), Hash(2)], max_pending=allowed
            )
    with pytest.raises(ValueError, match="names a transaction"):
        FixtureExpect()


def test_an_absence_after_a_head_needs_no_earlier_sight(spec: Any) -> None:
    """
    After a head a consumer judges by what the client returns by hash,
    so a transaction never named before, and a limit, can be named then.
    """
    a, b, c, d = (transaction(key) for key in (1, 2, 3, 4))
    steps = [
        Submit(txs=[a, b, c, d]),
        Expect(pending=[c]),
        AdvanceHead(timestamp=HEAD + 12),
        Expect(pending=[c], not_pending=[a], at_most=[(1, [b, d])]),
    ]
    # The specification still has to agree that `a` is gone by then.
    with pytest.raises(AssertionError, match="still valid after the new head"):
        filled(steps)
    spec.invalid = {spec.after[-1][1]}
    last = filled(steps)[-1].expect
    assert last is not None and len(last.limits) == 1


def test_a_submission_after_a_head_is_judged_after_it(spec: Any) -> None:
    """It meets the blocks so far and the time of the last head."""
    a, b, c = (transaction(key) for key in (1, 2, 3))
    late = [
        Submit(txs=[a]),
        Expect(pending=[a]),
        AdvanceHead(timestamp=HEAD + 12, txs=[b]),
        AdvanceHead(timestamp=HEAD + 100),
        Submit(txs=[c]),
    ]
    steps = filled([*late, Expect(pending=[a, c])])
    ha, hc = hash_of(steps, 0, 0), hash_of(steps, 4, 0)
    assert spec.alone == [ha, hc]
    assert spec.checked == [(0, ha, HEAD + 12), (2, hc, HEAD + 112)]
    spec.invalid = {hc}
    with pytest.raises(AssertionError, match="disagrees about its error"):
        filled([*late, Expect(pending=[a])])


def test_a_late_submission_may_be_expected_gone(spec: Any) -> None:
    """Submitted after the last head, nothing announced it before."""
    a, b = transaction(1), transaction(2)
    stale = transaction(3, error=TransactionException.NONCE_MISMATCH_TOO_LOW)
    steps = [
        Submit(txs=[a]),
        Expect(pending=[a]),
        AdvanceHead(timestamp=HEAD + 12, txs=[b]),
        Submit(txs=[stale]),
        Expect(pending=[a], not_pending=[stale]),
    ]
    # The specification has to agree that it is invalid by then.
    with pytest.raises(AssertionError, match="disagrees about its error"):
        filled(steps)
    spec.invalid = {spec.checked[-1][1]}
    expect = filled(steps)[-1].expect
    assert expect is not None and expect.not_pending == [spec.after[-1][1]]


def test_a_head_records_the_block_after_it(spec: Any) -> None:
    """A consumer is told what the pool validates against after a head."""
    del spec
    a = transaction(1)
    steps = filled(
        [
            Submit(txs=[a]),
            Expect(pending=[a]),
            AdvanceHead(timestamp=HEAD + 40),
            AdvanceHead(timestamp=HEAD + 90),
            Expect(pending=[a]),
        ]
    )
    heads = [s.advance_head for s in steps if s.advance_head is not None]
    assert [
        (int(h.next_block.number), int(h.next_block.timestamp)) for h in heads
    ] == [(int(ENV.number) + 1, HEAD + 52), (int(ENV.number) + 2, HEAD + 102)]


def test_a_fixture_is_one_shape() -> None:
    """A consumer is not handed a fixture it could pass without looking."""
    expect = FixtureStep(expect=FixtureExpect(pending=[Hash(1)]))
    submit = FixtureStep(submit=[b"\x01"])
    base: Any = dict(
        network=Bogota,
        config=FixtureConfig(),
        head=FixtureHead(number=0, timestamp=1, gas_limit=1, gas_used=0),
        next_block=FixtureNextBlock(number=1, timestamp=13),
        pre=Alloc(),
        mempool_ruleset="a-ruleset",
    )
    MempoolFixture(**base, steps=[submit, expect])
    MempoolFixture(**base, transaction=b"\x01", broadcast=False)
    shapes: List[Any] = [
        (dict(), "or `steps`"),
        (dict(transaction=b"\x01"), "or `steps`"),
        (dict(steps=[]), "last step states"),
        (dict(steps=[submit]), "last step states"),
        (dict(steps=[submit, expect], broadcast=True), "`steps` replaces"),
        (dict(steps=[submit, expect], transaction=b"\x01"), "replaces"),
    ]
    for shape, message in shapes:
        with pytest.raises(ValueError, match=message):
            MempoolFixture(**base, **shape)


SHAPE = "A_STATIC_RULE"
OTHER = "ANOTHER_STATIC_RULE"


def breaking(*keys_and_rules: Any, answer: Any = None) -> StaticRules:
    """
    Return a rule set of three rules that decides `SHAPE` and `OTHER`,
    broken by the sender with each key as given. Its judge returns
    `answer` for the sender with key 2 when one is given.
    """
    by_sender = {
        EOA(key=key, nonce=0): list(rules) for key, rules in keys_and_rules
    }

    def judge(tx: Any) -> Any:
        if answer is not None and tx.sender == EOA(key=2, nonce=0):
            return answer
        broken = by_sender[tx.sender] if tx.sender in by_sender else []
        return {rule: rule in broken for rule in (SHAPE, OTHER)}

    return StaticRules(
        rules=frozenset({SHAPE, OTHER, "A_RULE"}),
        decided=frozenset({SHAPE, OTHER}),
        judge=judge,
    )


def judged(static: Any, rules: List[str], absent: bool = True) -> Any:
    """Fill `control` beside a transaction from key 2; return the sources."""
    control, subject = transaction(1), transaction(2)
    expect = Expect(pending=[control], not_pending=[subject])
    if not absent:
        expect = Expect(pending=[control, subject])
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc(),
        steps=[Submit(txs=[control, subject]), expect],
        rules=rules,
        mempool_static_rules=static,
    )
    no_t8n: Any = None
    test._fixture_steps(no_t8n, Bogota, ENV, Alloc())
    return test.info()["expectationSources"]


def test_static_rules_judge_every_expectation(spec: Any) -> None:
    """An absence the rules explain is theirs; the rest is the author's."""
    del spec
    assert judged(breaking((2, [SHAPE])), [SHAPE]) == dict(author=1, rules=1)
    # Nothing static is broken, and the test names a rule that is not.
    assert judged(breaking(), [SHAPE, "A_RULE"]) == dict(author=2)
    assert judged(breaking(), ["A_RULE"], absent=False) == dict(author=2)
    refusals: List[Any] = [
        (breaking((2, [SHAPE])), [SHAPE], False, "expected pending breaks"),
        (breaking((1, [SHAPE])), [SHAPE], True, "expected pending breaks"),
        (breaking((2, [OTHER])), [SHAPE], True, "does not name"),
        (breaking((2, [SHAPE, OTHER])), [SHAPE], True, "does not name"),
        (breaking(), [SHAPE], True, "breaks none of the rules"),
        (breaking(), [SHAPE, OTHER], True, "breaks none of the rules"),
    ]
    # A judge answers for exactly the rules it is said to decide: one
    # that lost a rule would leave its absences to the author unseen.
    kept = {SHAPE: False, OTHER: False}
    renamed = {SHAPE: False, "A_RULE": False}
    # Nor does anything but a truth value read as kept or as broken.
    # Both hold for a transaction expected pending and for one absent.
    for absent in (True, False):
        for answer in (
            {},
            {SHAPE: True},
            kept | {"A_RULE": False},
            renamed,
            [SHAPE, OTHER],
        ):
            refusals.append(
                (breaking(answer=answer), [SHAPE], absent, "judge answered")
            )
        for value in (None, 0, 1, "no"):
            for rule in (SHAPE, OTHER):
                refusals.append(
                    (
                        breaking(answer=kept | {rule: value}),
                        [SHAPE],
                        absent,
                        "answers True or False",
                    )
                )
    outside = StaticRules(
        rules=frozenset({SHAPE}),
        decided=frozenset({SHAPE, OTHER}),
        judge=lambda _: kept,
    )
    refusals.append((outside, [SHAPE], True, "rule set does not have"))
    for static, rules, absent, message in refusals:
        with pytest.raises(AssertionError, match=message):
            judged(static, rules, absent)


def test_a_bounded_group_breaks_no_static_rule(spec: Any) -> None:
    """Any of the group may be held, so each must be admissible."""
    del spec
    control, a, b = transaction(1), transaction(2), transaction(3)
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc(),
        steps=[
            Submit(txs=[control, a, b]),
            Expect(pending=[control], at_most=[(1, [a, b])]),
        ],
        rules=["A_RULE"],
        mempool_static_rules=breaking((3, [SHAPE])),
    )
    no_t8n: Any = None
    with pytest.raises(AssertionError, match="expected pending breaks"):
        test._fixture_steps(no_t8n, Bogota, ENV, Alloc())


def test_after_a_head_the_specification_is_the_source(spec: Any) -> None:
    """What the specification judged is counted as its own."""
    a, b = transaction(1), transaction(2)
    spec.invalid = {b.with_signature_and_sender().hash}
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc(),
        steps=[
            Submit(txs=[a, b]),
            Expect(pending=[a, b]),
            AdvanceHead(timestamp=HEAD + 12),
            Expect(pending=[a], not_pending=[b]),
        ],
        rules=["A_RULE"],
        mempool_static_rules=NO_STATIC_RULES,
    )
    no_t8n: Any = None
    test._fixture_steps(no_t8n, Bogota, ENV, Alloc())
    assert test.info()["expectationSources"] == {
        "author": 2,
        "execution-specification": 2,
    }


def test_a_fill_needs_static_rules() -> None:
    """A tree that provides none is told, not filled unchecked."""
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc(),
        tx=transaction(1),
        broadcast=True,
        mempool_ruleset="a-ruleset",
    )
    no_t8n: Any = None
    with pytest.raises(AssertionError, match="mempool_static_rules"):
        test.make_mempool_test_fixture(no_t8n)


def test_static_rules_judge_a_single_transaction(spec: Any) -> None:
    """One transaction and its outcome are held to the same rules."""
    del spec

    def source(broadcast: bool, static: StaticRules, **fields: Any) -> Any:
        test = MempoolTest(
            fork=Bogota,
            pre=Alloc().with_genesis_accounts(),
            tx=transaction(2, **fields),
            broadcast=broadcast,
            rules=[SHAPE],
            mempool_ruleset="a-ruleset",
            mempool_static_rules=static,
        )
        no_t8n: Any = None
        test.make_mempool_test_fixture(no_t8n)
        return test.info()["expectationSources"]

    assert source(False, breaking((2, [SHAPE]))) == dict(rules=1)
    assert source(True, breaking()) == dict(author=1)
    with pytest.raises(AssertionError, match="expected pending breaks"):
        source(True, breaking((2, [SHAPE])))
    with pytest.raises(AssertionError, match="breaks none of the rules"):
        source(False, breaking())
    # What the specification rejects is its own, and is put to no rule.
    invalid = TransactionException.NONCE_MISMATCH_TOO_LOW
    assert source(False, breaking((2, [OTHER])), error=invalid) == {
        "execution-specification": 1
    }


@pytest.mark.parametrize("steps", [False, True])
def test_a_test_names_only_rules_of_its_rule_set(
    spec: Any, steps: bool
) -> None:
    """A misspelled rule would otherwise pass for one nothing decides."""
    del spec
    control, subject = transaction(1), transaction(2)
    shape: Any = dict(tx=subject, broadcast=False)
    if steps:
        shape = dict(
            steps=[
                Submit(txs=[control, subject]),
                Expect(pending=[control], not_pending=[subject]),
            ]
        )
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc().with_genesis_accounts(),
        **shape,
        rules=[SHAPE + "S"],
        mempool_ruleset="a-ruleset",
        mempool_static_rules=breaking(),
    )
    no_t8n: Any = None
    with pytest.raises(AssertionError, match="a-ruleset does not have"):
        test.make_mempool_test_fixture(no_t8n)


def sources(steps: List[Any], static: StaticRules) -> Any:
    """Fill `steps` and return how many expectations each source checked."""
    test = MempoolTest(
        fork=Bogota,
        pre=Alloc(),
        steps=steps,
        rules=["A_RULE"],
        mempool_static_rules=static,
    )
    no_t8n: Any = None
    test._fixture_steps(no_t8n, Bogota, ENV, Alloc())
    return test.info()["expectationSources"]


def test_every_kind_of_expectation_is_counted(spec: Any) -> None:
    """A group, a mined transaction and an invalid one each have a source."""
    control, a, b = transaction(1), transaction(2), transaction(3)
    grouped = [
        Submit(txs=[control, a, b]),
        Expect(pending=[control], at_most=[(1, [a, b])]),
    ]
    assert sources(grouped, NO_STATIC_RULES) == dict(author=3)
    control, a, b = transaction(1), transaction(2), transaction(3)
    mined = [
        Submit(txs=[control, a, b]),
        Expect(pending=[control], at_most=[(1, [a, b])]),
        AdvanceHead(timestamp=HEAD + 12, txs=[a]),
        Expect(pending=[control], not_pending=[a]),
    ]
    assert sources(mined, NO_STATIC_RULES) == {
        "author": 3,
        "execution-specification": 2,
    }
    # What the specification rejects needs no rule, and is not put to one.
    control = transaction(1)
    invalid = transaction(2, error=TransactionException.NONCE_MISMATCH_TOO_LOW)
    refused = [
        Submit(txs=[control, invalid]),
        Expect(pending=[control], not_pending=[invalid]),
    ]
    assert sources(refused, breaking()) == {
        "author": 1,
        "execution-specification": 1,
    }
    del spec


def test_a_pending_transaction_breaks_no_rule_after_a_head(spec: Any) -> None:
    """The rules a transaction's fields decide do not change with the head."""
    del spec
    control, a = transaction(1), transaction(2)
    steps = [
        Submit(txs=[control, a]),
        Expect(pending=[control]),
        AdvanceHead(timestamp=HEAD + 12),
        Expect(pending=[control, a]),
    ]
    with pytest.raises(AssertionError, match="expected pending breaks"):
        sources(steps, breaking((2, [SHAPE])))


def test_an_expectation_changes_only_after_something_happened(
    spec: Any,
) -> None:
    """No client can hold a transaction and then not, with nothing between."""
    del spec

    def flips(between: List[Any], first_pending: bool) -> List[Any]:
        control, a, late = transaction(1), transaction(2), transaction(3)
        holds = Expect(pending=[control, a])
        lacks = Expect(pending=[control], not_pending=[a])
        ordered = [holds, lacks] if first_pending else [lacks, holds]
        happened = [Submit(txs=[late])] if between else []
        return [Submit(txs=[control, a]), ordered[0], *happened, ordered[1]]

    for first_pending in (True, False):
        with pytest.raises(AssertionError, match="no submission or head"):
            sources(flips([], first_pending), NO_STATIC_RULES)
        changed = flips([True], first_pending)
        sources(changed, NO_STATIC_RULES)
        # The same again is no flip, and the first one back still is.
        sources([*changed, changed[-1]], NO_STATIC_RULES)
        with pytest.raises(AssertionError, match="no submission or head"):
            sources([*changed, changed[1]], NO_STATIC_RULES)


def test_a_limit_names_only_valid_transactions(spec: Any) -> None:
    """What may be pending is valid; what is not goes in `not_pending`."""
    del spec
    invalid = TransactionException.NONCE_MISMATCH_TOO_LOW
    for place in range(3):
        control, a, b, c = (transaction(key) for key in (1, 2, 3, 4))
        bad = transaction(5, error=invalid)
        limits = [
            [(1, [bad, a]), (1, [b, c])],
            [(1, [a, bad]), (1, [b, c])],
            [(1, [b, c]), (1, [a, bad])],
        ][place]
        steps = [
            Submit(txs=[control, a, b, c, bad]),
            Expect(pending=[control], at_most=limits),
        ]
        with pytest.raises(AssertionError, match="limit names must be valid"):
            sources(steps, NO_STATIC_RULES)
