"""Test how a client is made to build a new head."""

from types import SimpleNamespace
from typing import Any, List, Optional

import pytest

from execution_testing.base_types import Address, Bytes, Hash
from execution_testing.forks import Bogota
from execution_testing.rpc.rpc_types import JSONRPCError, PayloadStatusEnum

from .. import harness
from ..harness import METHOD_NOT_FOUND, PoolClient

A, B = Bytes(b"\x06a"), Bytes(b"\x06b")
POOLED = [Bytes(b"\x02pooled")]


BLOB_HASHES = [Hash(0x0B)]
REQUESTS = [Bytes(b"\x00request")]


def built(transactions: List[Bytes], extras: bool = False) -> Any:
    """Return what a client answers with a block of `transactions`."""
    bundle = SimpleNamespace(blob_versioned_hashes=lambda: BLOB_HASHES)
    return SimpleNamespace(
        execution_payload=SimpleNamespace(
            block_hash=Hash(7), transactions=list(transactions)
        ),
        blobs_bundle=bundle if extras else None,
        execution_requests=REQUESTS if extras else None,
    )


def head_client(
    monkeypatch: pytest.MonkeyPatch,
    testing_error: Optional[JSONRPCError] = None,
    verdict: PayloadStatusEnum = PayloadStatusEnum.VALID,
    extras: bool = False,
) -> Any:
    """Return a `PoolClient` with no container that records its calls."""
    client: Any = PoolClient.__new__(PoolClient)
    client.fork = Bogota
    client.client = SimpleNamespace(ip="127.0.0.1")
    client.built_from_pool = False
    client.asked = []
    client.heads = []
    client.payloads = []
    head = dict(hash=str(Hash(1)), gasLimit="0x64", slotNumber="0x5")
    client.eth = SimpleNamespace(get_block_by_number=lambda _: head)

    def new_payload(*arguments: Any, **named: Any) -> Any:
        client.payloads.append((arguments, named))
        return SimpleNamespace(status=verdict, validation_error="said so")

    client.engine = SimpleNamespace(new_payload=new_payload)
    client._set_head = client.heads.append
    client._build_from_pool = lambda parent, attributes: (
        client.asked.append(("pool", parent, attributes)) or built(POOLED)
    )

    class Testing:
        def __init__(self, url: str) -> None:
            assert url == "http://127.0.0.1:8545"

        def __enter__(self) -> "Testing":
            return self

        def __exit__(self, *_: Any) -> None:
            pass

        def build_block(
            self, parent: Hash, attributes: Any, transactions: List[Bytes]
        ) -> Any:
            if testing_error is not None:
                raise testing_error
            client.asked.append(("given", parent, attributes))
            return built(transactions, extras)

    monkeypatch.setattr(harness, "TestingRPC", Testing)
    return client


def test_a_block_is_built_from_the_transactions_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The block's transactions come back in its order, and it is the head."""
    client = head_client(monkeypatch)
    fees = Address(0xFEE)
    assert client.advance_head(1_000, [B, A], fees) == [B, A]
    assert not client.built_from_pool
    ((how, parent, attributes),) = client.asked
    assert (how, parent) == ("given", Hash(1))
    assert int(attributes.timestamp) == 1_000
    assert attributes.suggested_fee_recipient == fees
    assert int(attributes.slot_number) == 6
    assert int(attributes.target_gas_limit) == 0x64
    assert client.heads == [Hash(7)]
    # The client is given back its own block, by this fork's method.
    (((payload, beacon_root), named),) = client.payloads
    assert payload.block_hash == Hash(7)
    assert beacon_root == attributes.parent_beacon_block_root
    assert beacon_root is not None
    assert named == dict(version=5)


def test_a_block_goes_back_with_all_the_client_built(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Blob hashes and requests are passed on in the method's order."""
    client = head_client(monkeypatch, extras=True)
    client.advance_head(1_000, [A], Address(1))
    (((_, hashes, beacon_root, requests), _),) = client.payloads
    assert hashes == BLOB_HASHES and requests == REQUESTS
    assert beacon_root is not None


def test_a_client_without_the_method_builds_from_its_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The caller is told, and sees what the block really holds."""
    missing = JSONRPCError(METHOD_NOT_FOUND, "no such method")
    client = head_client(monkeypatch, testing_error=missing)
    assert client.advance_head(1_000, [A], Address(1)) == POOLED
    assert client.built_from_pool
    ((how, parent, attributes),) = client.asked
    assert (how, parent) == ("pool", Hash(1))
    # The pool is asked for the block the given transactions were for.
    given = head_client(monkeypatch)
    given.advance_head(1_000, [A], Address(1))
    assert attributes == given.asked[0][2]


def test_no_transactions_given_means_the_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without a list the block is the client's own choice."""
    client = head_client(monkeypatch)
    assert client.advance_head(1_000) == POOLED
    assert client.built_from_pool
    # An empty list is a block with nothing in it, not the pool's.
    assert client.advance_head(1_012, []) == []
    assert not client.built_from_pool


def test_a_block_the_client_cannot_build_or_take_is_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Any other answer is raised, never read as a missing method."""
    refused = JSONRPCError(-32000, "bad block")
    client = head_client(monkeypatch, testing_error=refused)
    with pytest.raises(JSONRPCError):
        client.advance_head(1_000, [A], Address(1))
    assert client.asked == [] and client.heads == []
    client = head_client(monkeypatch, verdict=PayloadStatusEnum.INVALID)
    with pytest.raises(RuntimeError, match="its own block"):
        client.advance_head(1_000, [A], Address(1))
    assert client.heads == []
