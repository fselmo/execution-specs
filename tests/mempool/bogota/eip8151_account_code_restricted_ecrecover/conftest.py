"""Pytest fixtures of these mempool tests."""

from dataclasses import replace

import pytest
from execution_testing import StaticRules

from ..eip8141_frame_transactions.spec import STATIC_RULES
from .spec import MempoolRule


@pytest.fixture
def mempool_static_rules() -> StaticRules:
    """Return the rule set with the rules this EIP would add to it."""
    return replace(
        STATIC_RULES, rules=STATIC_RULES.rules | frozenset(MempoolRule)
    )
