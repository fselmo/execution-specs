"""Defines the EIP-8298 public mempool rules the tests exercise."""

from enum import StrEnum

from tests.bogota.eip8298_setcodefrom.spec import ref_spec_8298

__all__ = ["MempoolRule", "ref_spec_8298"]


class MempoolRule(StrEnum):
    """IDs of the public mempool rules of EIP-8298."""

    MUTABLE_CODE = "FRAME_TRANSACTION_VALIDATION_PREFIX_MUTABLE_CODE"
    """
    A contract the validation prefix reaches whose code contains
    `SETCODEFROM` has mutable code, and is refused like an EIP-7702
    delegated account.
    """
