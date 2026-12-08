"""Pytest fixtures of these mempool tests."""

import pytest
from execution_testing import StaticRules

from ..eip8141_frame_transactions.spec import STATIC_RULES
from .spec import MempoolRule


@pytest.fixture
def mempool_static_rules() -> StaticRules:
    """Return the rule set with the rules this EIP would add to it."""
    return StaticRules(
        rules=STATIC_RULES.rules | frozenset(MempoolRule),
        judge=STATIC_RULES.judge,
    )
