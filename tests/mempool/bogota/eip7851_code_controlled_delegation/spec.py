"""Defines the EIP-7851 public mempool rules the tests exercise."""

from dataclasses import dataclass
from enum import StrEnum

__all__ = ["MempoolRule", "ref_spec_7851"]


@dataclass(frozen=True)
class ReferenceSpec:
    """Defines the reference spec version and git path."""

    git_path: str
    version: str


ref_spec_7851 = ReferenceSpec(
    "EIPS/eip-7851.md", "51325b10abbaeec54e6e3516cab8a119419b7ca5"
)


class MempoolRule(StrEnum):
    """IDs of the public mempool rules of EIP-7851."""

    ECDSA_DISABLED_SENDER = "ECDSA_TRANSACTION_SENDER_ECDSA_DISABLED"
    """
    An ECDSA-authenticated transaction whose sender holds an
    ECDSA-disabled delegation is rejected, and evicted when a new head
    gives its sender one.
    """
    MUTABLE_CODE = "FRAME_TRANSACTION_VALIDATION_PREFIX_MUTABLE_CODE"
    """
    An account with an ECDSA-disabled delegation has mutable code, like
    one with an EIP-7702 delegation. Regular code needs no rule.
    """
