"""
Tests of what the public mempool rules of
[EIP-8141: Frame Transaction](https://eips.ethereum.org/EIPS/eip-8141)
allow in the validation prefix of one transaction.

Each transaction the rules refuse is submitted beside a control: the same
transaction without the violation, which is admitted. A consumer that
watches a live node needs the control to tell a refusal from not seeing.
"""

import pytest
from execution_testing import (
    Address,
    Alloc,
    Bytecode,
    Frame,
    FrameFlag,
    FrameMode,
    Initcode,
    MempoolTestFiller,
    Op,
    Transaction,
    compute_create2_address,
)
from execution_testing.base_types import HexNumber
from execution_testing.forks.forks.eips.bogota.eip_8141 import (
    EXPIRY_VERIFIER_ADDRESS,
)

from ..builders import (
    APPROVE_EXECUTION,
    BALANCE,
    HARMLESS,
    PAY_GAS,
    approve,
    both_admitted,
    call_of,
    frame_tx,
    paymaster,
    refused_beside_control,
)
from .spec import MempoolRule, MempoolSpec, ref_spec_8141

REFERENCE_SPEC_GIT_PATH = ref_spec_8141.git_path
REFERENCE_SPEC_VERSION = ref_spec_8141.version

pytestmark = pytest.mark.valid_from("Bogota")

EXPIRY_GAS = 30_000
FAR_DEADLINE = 4_102_444_800  # 2100-01-01

BANNED = {
    "GASPRICE": Op.POP(Op.GASPRICE),
    # The next block is number 1: its own number reads zero, with no
    # lookup of an ancestor.
    "BLOCKHASH": Op.POP(Op.BLOCKHASH(1)),
    "COINBASE": Op.POP(Op.COINBASE),
    "TIMESTAMP": Op.POP(Op.TIMESTAMP),
    "NUMBER": Op.POP(Op.NUMBER),
    "PREVRANDAO": Op.POP(Op.PREVRANDAO),
    "GASLIMIT": Op.POP(Op.GASLIMIT),
    "BASEFEE": Op.POP(Op.BASEFEE),
    "BLOBBASEFEE": Op.POP(Op.BLOBBASEFEE),
    "SLOTNUM": Op.POP(Op.SLOTNUM),
    "BALANCE": Op.POP(Op.BALANCE(Op.ADDRESS)),
    "SELFBALANCE": Op.POP(Op.SELFBALANCE),
    "GAS": Op.POP(Op.GAS),
}
"""The banned opcodes that leave a transaction valid in a block."""

READS_TIMESTAMP = Op.POP(Op.TIMESTAMP)


@pytest.mark.parametrize("opcode", BANNED.values(), ids=BANNED.keys())
def test_banned_opcode(
    mempool_test: MempoolTestFiller, pre: Alloc, opcode: Bytecode
) -> None:
    """Refuse verify code that runs a banned opcode."""
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=frame_tx(pre, code=opcode + approve()),
        control=frame_tx(pre, code=HARMLESS + approve()),
        rule=MempoolRule.BANNED_OPCODE,
    )


def reads_in(pre: Alloc, position: str, code: Bytecode) -> Transaction:
    """Return a transaction that runs `code` at `position` of its prefix."""
    if position in ("static_call", "delegate_call"):
        call = Op.STATICCALL if position == "static_call" else Op.DELEGATECALL
        helper = pre.deploy_contract(code=code + Op.STOP)
        return frame_tx(pre, code=call_of(helper, call=call) + approve())
    if position == "only_verify":
        return frame_tx(
            pre,
            code=code + approve(APPROVE_EXECUTION),
            payer=paymaster(pre),
            verify_gas=30_000,
        )
    assert position == "pay"
    return frame_tx(pre, payer=paymaster(pre, code), verify_gas=30_000)


@pytest.mark.parametrize(
    "position", ["static_call", "delegate_call", "only_verify", "pay"]
)
def test_banned_opcode_position(
    mempool_test: MempoolTestFiller, pre: Alloc, position: str
) -> None:
    """Refuse a banned opcode wherever in the validation prefix it runs."""
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=reads_in(pre, position, READS_TIMESTAMP),
        control=reads_in(pre, position, HARMLESS),
        rule=MempoolRule.BANNED_OPCODE,
    )


def test_opcode_after_payer_is_set(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """Admit a banned opcode in a frame after the payer is set."""
    both_admitted(
        mempool_test,
        pre,
        subject=frame_tx(
            pre,
            sender_target=pre.deploy_contract(code=READS_TIMESTAMP + Op.STOP),
        ),
        control=frame_tx(
            pre, sender_target=pre.deploy_contract(code=HARMLESS + Op.STOP)
        ),
        rule=MempoolRule.AFTER_PREFIX,
    )


def test_gas_before_call(mempool_test: MempoolTestFiller, pre: Alloc) -> None:
    """Admit `GAS` when a call follows it immediately."""
    helper = pre.deploy_contract(code=Op.STOP)
    code = call_of(helper, gas=Op.GAS) + approve()
    # GAS (0x5a) immediately followed by STATICCALL (0xfa).
    assert bytes([0x5A, 0xFA]) in bytes(code)
    both_admitted(
        mempool_test,
        pre,
        subject=frame_tx(pre, code=code),
        control=frame_tx(pre, code=call_of(helper) + approve()),
        rule=MempoolRule.BANNED_OPCODE,
    )


def test_origin_is_not_banned(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """Admit `ORIGIN`, which the banned list leaves out."""
    both_admitted(
        mempool_test,
        pre,
        subject=frame_tx(pre, code=Op.POP(Op.ORIGIN) + approve()),
        control=frame_tx(pre, code=HARMLESS + approve()),
        rule=MempoolRule.BANNED_OPCODE,
    )


READS_SLOT = Op.POP(Op.SLOAD(0))


def test_storage_outside_sender(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """Refuse a read of a helper's storage; admit one of the sender's."""
    reader = pre.deploy_contract(code=READS_SLOT + Op.STOP, storage={0: 1})
    idle = pre.deploy_contract(code=HARMLESS + Op.STOP)
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=frame_tx(pre, code=call_of(reader) + approve()),
        control=frame_tx(
            pre,
            code=call_of(idle) + READS_SLOT + approve(),
            storage={0: 1},
        ),
        rule=MempoolRule.STORAGE_OUTSIDE_SENDER,
    )


def test_storage_through_delegatecall(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """
    Refuse a helper that reads its own slot; admit the same helper reached
    by `DELEGATECALL`, where it reads the sender's.
    """

    def reads_through(call: Op) -> Transaction:
        helper = pre.deploy_contract(code=READS_SLOT + Op.STOP, storage={0: 1})
        return frame_tx(
            pre, code=call_of(helper, call=call) + approve(), storage={0: 1}
        )

    refused_beside_control(
        mempool_test,
        pre,
        forbidden=reads_through(Op.STATICCALL),
        control=reads_through(Op.DELEGATECALL),
        rule=MempoolRule.STORAGE_OUTSIDE_SENDER,
    )


@pytest.mark.parametrize("reach", ["extcodesize", "call"])
def test_target_without_code(
    mempool_test: MempoolTestFiller, pre: Alloc, reach: str
) -> None:
    """Refuse `EXTCODESIZE` of, or a call to, an address with no code."""

    def reaching(target: Address) -> Transaction:
        if reach == "extcodesize":
            return frame_tx(
                pre, code=Op.POP(Op.EXTCODESIZE(target)) + approve()
            )
        return frame_tx(pre, code=call_of(target) + approve())

    refused_beside_control(
        mempool_test,
        pre,
        forbidden=reaching(pre.nonexistent_account()),
        control=reaching(pre.deploy_contract(code=Op.STOP)),
        rule=MempoolRule.CALL_TARGET,
    )


def expiry_frame(deadline: int) -> Frame:
    """Return an expiry verifier frame for `deadline`."""
    return Frame(
        mode=FrameMode.VERIFY,
        flags=0,
        target=Address(EXPIRY_VERIFIER_ADDRESS),
        gas_limit=EXPIRY_GAS,
        state_gas_limit=0,
        data=deadline.to_bytes(8, "big"),
    )


FACTORY = (
    Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
    + Op.POP(Op.CREATE2(value=0, offset=0, size=Op.CALLDATASIZE, salt=0))
    + Op.STOP
)
ACCOUNT_INITCODE = Initcode(deploy_code=approve())


DEPLOY_GAS = 60_000


def deploying(
    pre: Alloc,
    deploy_state_gas: int,
    verify_gas: int = 30_000,
    verify_state_gas: int = 0,
) -> Transaction:
    """Return `deploy` then `self_verify`: a factory makes the sender."""
    factory = pre.deploy_contract(code=FACTORY)
    sender = compute_create2_address(factory, 0, ACCOUNT_INITCODE)
    pre.fund_address(sender, BALANCE)
    deploy = Frame(
        mode=FrameMode.DEFAULT,
        flags=0,
        target=factory,
        gas_limit=DEPLOY_GAS,
        state_gas_limit=deploy_state_gas,
        data=bytes(ACCOUNT_INITCODE),
    )
    return frame_tx(
        pre,
        sender=sender,
        nonce=0,
        before=[deploy],
        verify_gas=verify_gas,
        verify_state_gas=verify_state_gas,
    )


def prefix_of(pre: Alloc, shape: str, total: int) -> Transaction:
    """Return a transaction whose prefix sums to `total` against the cap."""
    if shape == "self_verify":
        return frame_tx(pre, verify_gas=total)
    if shape == "self_verify_codeless":
        # The sender's proof frame is part of the prefix, at the budget
        # the framework gives the one it adds.
        sender = pre.fund_eoa(BALANCE)
        proof_gas = int(Frame.proof(sender).gas_limit)
        return frame_tx(pre, sender=sender, verify_gas=total - proof_gas)
    if shape == "only_verify_pay":
        return frame_tx(pre, payer=paymaster(pre), verify_gas=total - PAY_GAS)
    if shape == "deploy_self_verify":
        return deploying(pre, 450_000, verify_gas=total - DEPLOY_GAS)
    assert shape == "expiry_self_verify"
    return frame_tx(
        pre, before=[expiry_frame(FAR_DEADLINE)], verify_gas=total - EXPIRY_GAS
    )


@pytest.mark.parametrize(
    "shape",
    [
        "self_verify",
        "self_verify_codeless",
        "only_verify_pay",
        "deploy_self_verify",
        "expiry_self_verify",
    ],
)
def test_verify_gas_cap(
    mempool_test: MempoolTestFiller, pre: Alloc, shape: str
) -> None:
    """Refuse a prefix one gas over `MAX_VERIFY_GAS`; admit one at it."""
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=prefix_of(pre, shape, MempoolSpec.MAX_VERIFY_GAS + 1),
        control=prefix_of(pre, shape, MempoolSpec.MAX_VERIFY_GAS),
        rule=MempoolRule.VERIFY_GAS,
    )


@pytest.mark.parametrize(
    "shape",
    [
        "self_verify",
        "self_verify_codeless",
        "deploy",
        "deploy_and_self_verify",
        "only_verify_and_pay",
    ],
)
def test_verify_state_gas_cap(
    mempool_test: MempoolTestFiller, pre: Alloc, shape: str
) -> None:
    """
    Refuse a prefix one over `MAX_VERIFY_STATE_GAS`; admit one at it. The
    budget is summed over the frames of the prefix when two carry one.
    """
    shared = 1_000

    def budgeting(state_gas: int) -> Transaction:
        if shape == "deploy":
            return deploying(pre, state_gas)
        if shape == "deploy_and_self_verify":
            return deploying(pre, state_gas - shared, verify_state_gas=shared)
        if shape == "only_verify_and_pay":
            tx = frame_tx(
                pre,
                payer=paymaster(pre),
                verify_gas=30_000,
                verify_state_gas=state_gas - shared,
            )
            assert tx.frames is not None
            (pay,) = [
                frame
                for frame in tx.frames
                if frame.flags == FrameFlag.APPROVE_PAYMENT
            ]
            pay.state_gas_limit = HexNumber(shared)
            return tx
        return frame_tx(
            pre,
            eoa=shape == "self_verify_codeless",
            verify_state_gas=state_gas,
        )

    refused_beside_control(
        mempool_test,
        pre,
        forbidden=budgeting(MempoolSpec.MAX_VERIFY_STATE_GAS + 1),
        control=budgeting(MempoolSpec.MAX_VERIFY_STATE_GAS),
        rule=MempoolRule.VERIFY_STATE_GAS,
    )


def test_state_gas_after_the_prefix_is_not_counted(
    mempool_test: MempoolTestFiller, pre: Alloc
) -> None:
    """Admit a frame after the prefix with a state budget over the cap."""
    subject = frame_tx(pre)
    assert subject.frames is not None
    subject.frames[-1].state_gas_limit = HexNumber(
        MempoolSpec.MAX_VERIFY_STATE_GAS + 1
    )
    both_admitted(
        mempool_test,
        pre,
        subject=subject,
        control=frame_tx(pre),
        rule=MempoolRule.VERIFY_STATE_GAS,
    )


@pytest.mark.parametrize("position", ["right_after_the_prefix", "last"])
@pytest.mark.parametrize("eoa", [False, True], ids=["contract", "codeless"])
def test_verify_frame_after_prefix(
    mempool_test: MempoolTestFiller, pre: Alloc, eoa: bool, position: str
) -> None:
    """Refuse a `VERIFY` frame after the prefix; admit a `DEFAULT` one."""

    def trailing(mode: FrameMode) -> Transaction:
        extra = Frame(
            mode=mode,
            flags=0,
            target=pre.deploy_contract(code=Op.STOP),
            gas_limit=30_000,
            state_gas_limit=0,
        )
        tx = frame_tx(pre, eoa=eoa, after=[extra])
        if position == "right_after_the_prefix":
            assert tx.frames is not None
            tx.frames.insert(-1, tx.frames.pop())
        return tx

    refused_beside_control(
        mempool_test,
        pre,
        forbidden=trailing(FrameMode.VERIFY),
        control=trailing(FrameMode.DEFAULT),
        rule=MempoolRule.VERIFY_AFTER_PREFIX,
    )


@pytest.mark.parametrize(
    "prefix",
    ["deploy", "only_verify_pay", "expiry_self_verify", "expiry_codeless"],
)
def test_recognized_prefix(
    mempool_test: MempoolTestFiller, pre: Alloc, prefix: str
) -> None:
    """Admit each recognized validation prefix beside a plain self-verify."""
    eoa = prefix == "expiry_codeless"
    if prefix == "deploy":
        subject = deploying(pre, 450_000)
    elif prefix == "only_verify_pay":
        subject = frame_tx(pre, payer=paymaster(pre), verify_gas=30_000)
    else:
        subject = frame_tx(pre, eoa=eoa, before=[expiry_frame(FAR_DEADLINE)])
    both_admitted(
        mempool_test,
        pre,
        subject=subject,
        control=frame_tx(pre, eoa=eoa),
        rule=MempoolRule.PREFIX_SHAPE,
    )


@pytest.mark.parametrize(
    "prefix",
    [
        "two_deploys",
        "expiry_after_deploy",
        "verify_without_scope",
    ],
)
def test_unrecognized_prefix(
    mempool_test: MempoolTestFiller, pre: Alloc, prefix: str
) -> None:
    """
    Refuse a prefix with a second `deploy` frame, with the expiry
    verifier frame after `deploy`, or with a `VERIFY` frame of no scope
    that is not the expiry verifier's; admit the recognized form of each.
    """
    plain = Frame(
        mode=FrameMode.DEFAULT,
        flags=0,
        target=pre.deploy_contract(code=Op.STOP),
        gas_limit=10_000,
        state_gas_limit=0,
    )
    expiry = expiry_frame(FAR_DEADLINE)
    if prefix == "two_deploys":
        forbidden, control = [plain, plain], [plain]
    elif prefix == "verify_without_scope":
        forbidden = [plain.copy(mode=FrameMode.VERIFY)]
        control = [expiry]
    else:
        forbidden, control = [plain, expiry], [expiry, plain]
    refused_beside_control(
        mempool_test,
        pre,
        forbidden=frame_tx(pre, before=forbidden, verify_gas=30_000),
        control=frame_tx(pre, before=control, verify_gas=30_000),
        rule=MempoolRule.PREFIX_SHAPE,
    )
