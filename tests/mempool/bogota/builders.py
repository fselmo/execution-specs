"""Frame transactions the Bogota mempool tests are built from."""

from typing import List

from execution_testing import (
    EOA,
    Address,
    Alloc,
    Bytecode,
    Bytes,
    Expect,
    Frame,
    FrameFlag,
    FrameMode,
    FrameSignature,
    FrameSignatureScheme,
    MempoolTestFiller,
    Op,
    Submit,
    Transaction,
)
from execution_testing.base_types import StorageRootType

APPROVE_EXECUTION = FrameFlag.APPROVE_EXECUTION
APPROVE_PAYMENT = FrameFlag.APPROVE_PAYMENT
APPROVE_BOTH = APPROVE_EXECUTION | APPROVE_PAYMENT

VERIFY_GAS = 60_000
PAY_GAS = 30_000
SENDER_GAS = 50_000
CALL_GAS = 20_000
MAX_FEE = 10**17
PRIORITY_FEE = 2 * 10**9
BALANCE = 10**18

HARMLESS = Op.POP(Op.PUSH1(0))
"""Code that does nothing a rule forbids, in place of code that does."""


def approve(scope: int = APPROVE_BOTH) -> Bytecode:
    """Return code that approves with `scope`."""
    return Op.APPROVE(0, 0, scope)


def call_of(
    target: Address, gas: int | Bytecode = CALL_GAS, call: Op = Op.STATICCALL
) -> Bytecode:
    """Return code that calls `target` with `call` and drops the result."""
    return Op.POP(call(gas=gas, address=target))


def signature(signer: EOA) -> FrameSignature:
    """Return the signature entry `signer` signs the transaction with."""
    return FrameSignature(
        scheme=FrameSignatureScheme.SECP256K1,
        signer=Bytes(Address(signer)),
        secret_key=signer.key,
    )


def frame_tx(
    pre: Alloc,
    *,
    code: Bytecode | None = None,
    eoa: bool = False,
    storage: StorageRootType | None = None,
    verify_gas: int = VERIFY_GAS,
    verify_state_gas: int = 0,
    before: List[Frame] | None = None,
    after: List[Frame] | None = None,
    payer: Address | EOA | None = None,
    sender: Address | EOA | None = None,
    nonce: int | None = None,
    sender_target: Address | None = None,
    sender_data: bytes = b"",
    fee_percent: int = 100,
) -> Transaction:
    """
    Return `[before..., verify, (pay), SENDER, after...]`.

    The sender is a contract running `code` (default: approve alone), a
    code-less account verified by default code when `eoa`, or `sender`
    as given. With `payer` the prefix is `only_verify` then `pay`; a
    payer given as a key has no code and signs for the payment.
    """
    scope = APPROVE_BOTH if payer is None else APPROVE_EXECUTION
    if sender is None:
        if eoa:
            sender = pre.fund_eoa(BALANCE)
        else:
            sender = pre.deploy_contract(
                code=code if code is not None else approve(scope),
                balance=BALANCE,
                storage=storage or {},
            )
    if nonce is None:
        nonce = 0 if isinstance(sender, EOA) else 1
    frames = list(before or [])
    frames.append(
        Frame(
            mode=FrameMode.VERIFY,
            flags=scope,
            gas_limit=verify_gas,
            state_gas_limit=verify_state_gas,
        )
    )
    if payer is not None:
        frames.append(
            Frame(
                mode=FrameMode.VERIFY,
                flags=APPROVE_PAYMENT,
                target=Address(payer),
                gas_limit=PAY_GAS,
                state_gas_limit=0,
            )
        )
    frames.append(
        Frame(
            mode=FrameMode.SENDER,
            target=sender_target or pre.deploy_contract(code=Op.STOP),
            gas_limit=SENDER_GAS,
            state_gas_limit=0,
            data=sender_data,
        )
    )
    frames.extend(after or [])
    signatures = None
    if isinstance(payer, EOA):
        # Default code reads the payer's entry at index 1, so the
        # sender's comes first.
        assert isinstance(sender, EOA), "a code-less payer needs one as sender"
        signatures = [signature(sender), signature(payer)]
    return Transaction(
        sender=sender,
        nonce=nonce,
        frames=frames,
        signatures=signatures,
        max_fee=MAX_FEE * fee_percent // 100,
        max_priority_fee_per_gas=PRIORITY_FEE * fee_percent // 100,
    )


def paymaster(pre: Alloc, code: Bytecode | None = None) -> Address:
    """Return a funded non-canonical paymaster that approves payment."""
    return pre.deploy_contract(
        code=(code or Bytecode()) + approve(APPROVE_PAYMENT), balance=BALANCE
    )


def refused_beside_control(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    forbidden: Transaction,
    control: Transaction,
    rule: str,
    **kwargs: object,
) -> None:
    """Expect `forbidden` absent beside `control`, which is pending."""
    mempool_test(
        pre=pre,
        steps=[
            Submit(txs=[forbidden, control]),
            Expect(pending=[control], not_pending=[forbidden]),
        ],
        rules=[rule],
        **kwargs,
    )


def both_admitted(
    mempool_test: MempoolTestFiller,
    pre: Alloc,
    subject: Transaction,
    control: Transaction,
    rule: str,
    **kwargs: object,
) -> None:
    """Expect `subject`, which the rules allow, pending beside `control`."""
    mempool_test(
        pre=pre,
        steps=[
            Submit(txs=[subject, control]),
            Expect(pending=[subject, control]),
        ],
        rules=[rule],
        **kwargs,
    )
