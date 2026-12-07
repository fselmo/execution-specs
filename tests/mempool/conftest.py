"""Pytest fixtures shared by the mempool tests."""

import os

import pytest
from execution_testing import Environment, StaticRules
from execution_testing.specs.mempool import HEAD_BLOCK_TIME

from .bogota.eip8141_frame_transactions.spec import STATIC_RULES

DEFAULT_HEAD_TIMESTAMP = 988
"""The head's timestamp unless `MEMPOOL_HEAD_TIMESTAMP` gives another."""


@pytest.fixture
def mempool_ruleset() -> str:
    """Return the admission rule set the mempool tests assume."""
    return "public-mempool-v1"


@pytest.fixture
def mempool_static_rules() -> StaticRules:
    """Return the rules of that rule set a transaction's fields decide."""
    return STATIC_RULES


@pytest.fixture
def head_timestamp() -> int:
    """
    Return the timestamp of the head the pool validates against.

    A consumer that starts a live node fills with the current time in
    `MEMPOOL_HEAD_TIMESTAMP`: some clients measure deadlines against
    their clock, and a transaction's hash covers its deadline.
    """
    return int(
        os.environ.get("MEMPOOL_HEAD_TIMESTAMP", DEFAULT_HEAD_TIMESTAMP)
    )


@pytest.fixture
def env(head_timestamp: int) -> Environment:
    """Return the environment of the block after the head."""
    return Environment(timestamp=head_timestamp + HEAD_BLOCK_TIME)
