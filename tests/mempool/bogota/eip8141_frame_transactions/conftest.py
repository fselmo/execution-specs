"""Collection settings of the EIP-8141 mempool tests."""

# Written for `forks/bogota`: they import helpers that this branch, based
# on `devnets/bogota/2`, does not have. Remove the entries once it does.
collect_ignore = [
    "deployment.py",
    "test_account_deployment.py",
    "test_banned_opcodes.py",
    "test_storage_access.py",
    "test_transaction_validity.py",
]
