"""Test the delegation designations and the forks that recognize them."""

import importlib
import importlib.util
import re
from typing import List, Set

import pytest

from execution_testing.base_types import Address

from ..delegation_designation import DelegationDesignation
from ..forks.forks import Cancun, Prague
from ..helpers import ALL_FORKS, Fork


def spec_fork_module(fork: Fork) -> str:
    """Return the name of the specification's package for `fork`."""
    snake_case = re.sub(r"(?<!^)(?=[A-Z][a-z])", "_", fork.name())
    return f"ethereum.forks.{snake_case.lower()}"


def forks_in_the_specification() -> List[Fork]:
    """Return the forks that have a package in the specification."""
    return [
        fork
        for fork in sorted(ALL_FORKS, key=str)
        if importlib.util.find_spec(spec_fork_module(fork)) is not None
    ]


def spec_delegation_markers(fork: Fork) -> Set[bytes]:
    """
    Return the delegation markers the specification of `fork` defines,
    every `*DELEGATION_MARKER` constant of its delegation module.
    """
    module_name = f"{spec_fork_module(fork)}.vm.eoa_delegation"
    if importlib.util.find_spec(module_name) is None:
        return set()
    module = importlib.import_module(module_name)
    return {
        value
        for name, value in vars(module).items()
        if name.endswith("DELEGATION_MARKER")
    }


@pytest.mark.parametrize("fork", forks_in_the_specification(), ids=str)
def test_delegation_designations_match_the_specification(fork: Fork) -> None:
    """
    A fork lists exactly the delegation markers its specification defines,
    so a designation the specification adds cannot go untested.
    """
    designations = fork.delegation_designations()
    assert len(set(designations)) == len(designations)
    assert {bytes(d) for d in designations} == spec_delegation_markers(fork)


def test_delegation_designations_start_at_prague() -> None:
    """The EIP-7702 designation is recognized from Prague on."""
    assert Cancun.delegation_designations() == []
    assert Prague.delegation_designations() == [
        DelegationDesignation.ECDSA_ENABLED
    ]


@pytest.mark.parametrize("designation", list(DelegationDesignation), ids=str)
def test_designate(designation: DelegationDesignation) -> None:
    """
    `designate` writes the prefix followed by the delegate, and the member
    compares and concatenates as the prefix bytes.
    """
    delegate = Address(0x1234)
    code = designation.designate(delegate)
    assert code == bytes(designation) + bytes(delegate)
    assert code == designation + delegate
    assert DelegationDesignation(bytes(designation)) is designation


def test_designation_id() -> None:
    """A member renders as its lowercase name, used as a test id."""
    assert str(DelegationDesignation.ECDSA_ENABLED) == "ecdsa_enabled"
