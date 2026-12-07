"""
Tests of the public mempool rules of
[EIP-8298: SETCODEFROM](https://eips.ethereum.org/EIPS/eip-8298)
for frame transactions whose validation calls a contract that can
change its own code.
"""

import pytest
from execution_testing import (
    Address,
    AdvanceHead,
    Alloc,
    Conditional,
    Environment,
    Expect,
    MempoolTestFiller,
    Op,
    Submit,
    Transaction,
)
from execution_testing.specs.mempool import HEAD_BLOCK_TIME

from ..builders import (
    CALL_GAS,
    approve,
    both_admitted,
    frame_tx,
    refused_beside_control,
)
from .spec import MempoolRule, ref_spec_8298

REFERENCE_SPEC_GIT_PATH = ref_spec_8298.git_path
REFERENCE_SPEC_VERSION = ref_spec_8298.version

pytestmark = pytest.mark.valid_from("Bogota")

MUTABLE_HELPER = Conditional(
    condition=Op.CALLDATASIZE,
    if_true=Conditional(
        condition=Op.SETCODEFROM(Op.CALLDATALOAD(0)),
        if_true=Op.STOP,
        if_false=Op.REVERT(0, 0),
    ),
    if_false=Op.STOP,
)
"""
A helper that succeeds when called without data, and adopts the code of
the account named in its calldata when called with some.
"""

IMMUTABLE_HELPER = Conditional(
    condition=Op.CALLDATASIZE,
    if_true=Op.REVERT(0, 0),
    if_false=Op.STOP,
)
"""The same helper without the instruction: its code cannot change."""


def relies_on(pre: Alloc, helper: Address) -> Transaction:
    """
    Return a transaction whose verify code approves only while a call to
    `helper` succeeds.
    """
    verify_code = Conditional(
        condition=Op.STATICCALL(gas=CALL_GAS, address=helper),
        if_true=approve(),
        if_false=Op.REVERT(0, 0),
    )
    return frame_tx(pre, code=verify_code)


def test_helper_with_mutable_code_is_refused(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Refuse validation that calls a helper whose code contains
    `SETCODEFROM`; admit the same validation against a helper without it.
    """
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=relies_on(pre, pre.deploy_contract(code=MUTABLE_HELPER)),
        control=relies_on(pre, pre.deploy_contract(code=IMMUTABLE_HELPER)),
        rule=MempoolRule.MUTABLE_CODE,
    )


@pytest.mark.parametrize("count", [2, 10, 50])
def test_helper_adopts_code(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    env: Environment,
    head_timestamp: int,
    count: int,
) -> None:
    """
    Drop every transaction whose validation calls a helper once the helper
    has adopted code that reverts.

    `count` senders call one helper. A block then has the helper adopt
    reverting code, and all of them are invalid at once. A transaction
    that calls a helper whose code cannot change stays pending. Whether
    a node admits the senders in the first place is not expected here,
    `test_helper_with_mutable_code_is_refused` is the test of that:
    after the block none may be left, however many there were.
    """
    reverting = pre.deploy_contract(code=Op.REVERT(0, 0))
    helper = pre.deploy_contract(code=MUTABLE_HELPER)
    dependents = [relies_on(pre, helper) for _ in range(count)]
    assert len({tx.sender for tx in dependents}) == count
    bystander = relies_on(pre, pre.deploy_contract(code=IMMUTABLE_HELPER))
    control = frame_tx(pre)
    adoption = Transaction(
        sender=pre.fund_eoa(),
        to=helper,
        data=bytes(reverting).rjust(32, b"\0"),
        gas_limit=200_000,
    )
    mempool_test(
        env=env,
        pre=pre,
        steps=[
            Submit(txs=[*dependents, bystander, control]),
            Expect(pending=[bystander, control]),
            AdvanceHead(
                timestamp=head_timestamp + HEAD_BLOCK_TIME, txs=[adoption]
            ),
            Expect(pending=[bystander, control], not_pending=dependents),
        ],
        rules=[MempoolRule.MUTABLE_CODE],
    )


def reads_code_of(pre: Alloc, helper: Address, read: Op) -> Transaction:
    """
    Return a transaction whose verify code reads the code of `helper`
    with `read`, and approves whatever it finds.
    """
    if read == Op.EXTCODECOPY:
        looks = Op.EXTCODECOPY(helper, 0, 0, 1)
    else:
        looks = Op.POP(read(helper))
    return frame_tx(pre, code=looks + approve())


@pytest.mark.parametrize(
    "read", [Op.EXTCODESIZE, Op.EXTCODEHASH, Op.EXTCODECOPY]
)
def test_reading_mutable_code_is_refused(
    mempool_test: MempoolTestFiller, pre: Alloc, read: Op
) -> None:
    """
    Refuse validation that reads the code of a contract containing
    `SETCODEFROM`, which it need not call to depend on; admit the same
    read of a contract without it.
    """
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=reads_code_of(
            pre, pre.deploy_contract(code=MUTABLE_HELPER), read
        ),
        control=reads_code_of(
            pre, pre.deploy_contract(code=IMMUTABLE_HELPER), read
        ),
        rule=MempoolRule.MUTABLE_CODE,
    )


LIBRARY_USER = Conditional(
    condition=Op.CALLDATASIZE,
    if_true=Op.REVERT(0, 0),
    if_false=Op.STOP,
)
"""Stands in for a proxy: its own code holds no `SETCODEFROM`."""


def test_mutable_code_reached_by_delegatecall_is_refused(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Refuse validation that reaches code containing `SETCODEFROM` through
    a `DELEGATECALL` of a helper whose own code has none; admit the same
    helper delegating to code without it.
    """

    def proxy_to(library: Address) -> Address:
        return pre.deploy_contract(
            code=Op.POP(Op.DELEGATECALL(gas=CALL_GAS // 2, address=library))
            + Op.STOP
        )

    refused_beside_control(
        mempool_test,
        pre,
        forbidden=relies_on(
            pre, proxy_to(pre.deploy_contract(code=MUTABLE_HELPER))
        ),
        control=relies_on(
            pre, proxy_to(pre.deploy_contract(code=IMMUTABLE_HELPER))
        ),
        rule=MempoolRule.MUTABLE_CODE,
    )


def test_opcode_byte_in_push_data_is_not_the_instruction(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Admit validation that calls a helper whose code holds the byte of
    `SETCODEFROM` only as the data of a `PUSH`: it has no such
    instruction and cannot change its code.
    """
    assert bytes(Op.SETCODEFROM)[-1:] == b"\xa7"
    looks_mutable = Op.POP(Op.PUSH1(0xA7)) + IMMUTABLE_HELPER
    both_admitted(
        mempool_test,
        pre,
        subject=relies_on(pre, pre.deploy_contract(code=looks_mutable)),
        control=relies_on(pre, pre.deploy_contract(code=IMMUTABLE_HELPER)),
        rule=MempoolRule.MUTABLE_CODE,
    )


def test_sender_code_with_the_instruction_is_not_mutable(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Admit a sender whose own code contains `SETCODEFROM` on a path its
    validation does not take: the sender's code is not treated as mutable
    for containing it.
    """
    verify_code = Conditional(
        condition=Op.CALLDATASIZE,
        if_true=Op.POP(Op.SETCODEFROM(Op.CALLDATALOAD(0))) + Op.STOP,
        if_false=approve(),
    )
    both_admitted(
        mempool_test,
        pre,
        subject=frame_tx(pre, code=verify_code),
        control=frame_tx(pre),
        rule=MempoolRule.MUTABLE_CODE,
    )
