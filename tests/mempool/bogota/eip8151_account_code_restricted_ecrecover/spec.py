"""Defines the EIP-8151 public mempool rules the tests exercise."""

from enum import StrEnum

from tests.bogota.eip8151_account_code_restricted_ecrecover.spec import (
    ref_spec_8151,
)

__all__ = ["MempoolRule", "ref_spec_8151"]


class MempoolRule(StrEnum):
    """IDs of the public mempool rules of EIP-8151."""

    SIGNER_DEPENDENCY = "FRAME_TRANSACTION_SIGNER_DEPENDENCY"
    """
    A transaction is revalidated when an address its validation
    recovers with `ecrecover` gains or loses code.
    """
