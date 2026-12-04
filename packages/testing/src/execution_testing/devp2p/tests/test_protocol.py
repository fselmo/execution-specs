"""
Tests for the version-switchable eth protocol layer.

The wire shapes asserted here are taken from the devp2p specification
(`caps/eth.md`) and cross-checked against geth's
`eth/protocols/eth/protocol.go`.
"""

import sys
from typing import Any, Callable, Dict, List, cast

import ethereum_rlp as eth_rlp
import pytest
from ethereum_rlp.exceptions import EncodingError
from ethereum_types.numeric import Uint

from execution_testing.base_types import Hash

from ..protocol import (
    ETH_PROTOCOLS,
    GENESIS_FORK_ONLY,
    EthVersion,
    ForkId,
    ForkSchedule,
    MessageCode,
    ProtocolError,
    Status,
    TransactionAnnouncement,
    decode_get_block_access_lists,
    decode_get_block_bodies,
    decode_get_block_headers,
    decode_get_pooled_transactions,
    decode_hello,
    decode_new_pooled_transaction_hashes,
    decode_pooled_transactions,
    decode_transactions,
    encode_get_pooled_transactions,
    encode_hello,
    encode_list,
    encode_new_pooled_transaction_hashes,
    encode_pooled_transactions,
    encode_transactions,
    fork_id,
    highest_common_eth_version,
    is_legacy_transaction,
    peek_request_id,
)
from .handshake_vectors import HELLO_WITH_EXTRA_ELEMENTS
from .stubs import LEGACY_TRANSACTION as LEGACY
from .stubs import TYPED_TRANSACTION as TYPED

GETH_LIKE_CAPABILITIES = [
    ("eth", 69),
    ("eth", 70),
    ("eth", 71),
    ("eth", 72),
    ("snap", 1),
]
"""What a current geth advertises (eth 69-72 plus snap/1)."""


def _decode_status(payload: bytes) -> tuple[int, int, bytes]:
    """Return the version, network identifier and genesis hash sent."""
    fields = eth_rlp.decode(payload)
    assert isinstance(fields, list) and len(fields) >= 3
    return (
        int.from_bytes(bytes(fields[0]), "big"),
        int.from_bytes(bytes(fields[1]), "big"),
        bytes(fields[2]),
    )


NEGOTIATIONS = {
    "highest-shared": (tuple(ETH_PROTOCOLS), GETH_LIKE_CAPABILITIES, 72),
    **{
        f"pinned-{int(version)}": ((version,), GETH_LIKE_CAPABILITIES, version)
        for version in ETH_PROTOCOLS
    },
    "no-common-version": ((EthVersion.ETH_71,), [("eth", 69)], None),
    # A snap capability version never joins the eth negotiation.
    "other-capability": (
        (EthVersion.ETH_69, EthVersion.ETH_70, EthVersion.ETH_71),
        [("snap", 71)],
        None,
    ),
}


class TestNegotiation:
    """The RLPx rule: highest shared version of the shared capability."""

    @pytest.mark.parametrize(
        "local,remote,negotiated",
        NEGOTIATIONS.values(),
        ids=NEGOTIATIONS.keys(),
    )
    def test_the_highest_shared_eth_version_wins(
        self,
        local: tuple[EthVersion, ...],
        remote: list[tuple[str, int]],
        negotiated: int | None,
    ) -> None:
        """Every shared version counts, any other capability does not."""
        assert highest_common_eth_version(local, remote) == negotiated


class TestHello:
    """The advertised capability set is data."""

    @pytest.mark.parametrize(
        "versions, advertised",
        [((71, 69, 70), [69, 70, 71]), ((70,), [70])],
        ids=["every-version-sorted", "single-version"],
    )
    def test_hello_advertises_one_pair_per_version(
        self, versions: tuple[int, ...], advertised: list[int]
    ) -> None:
        """Each version becomes its own ("eth", version) pair, ascending."""
        payload = encode_hello("peer/v0", b"\x01" * 64, versions)
        _, _, capabilities = decode_hello(payload)
        assert capabilities == [("eth", version) for version in advertised]

    def test_hello_declares_p2p_version_5_and_identity(self) -> None:
        """Hello carries base protocol 5 (snappy), the port and the key."""
        payload = encode_hello(
            "peer/v0", b"\x01" * 64, (69,), listen_port=30303
        )
        fields = eth_rlp.decode(payload)
        assert isinstance(fields, list) and len(fields) == 5
        assert int.from_bytes(bytes(fields[0]), "big") == 5
        assert int.from_bytes(bytes(fields[3]), "big") == 30303
        assert bytes(fields[4]) == b"\x01" * 64

    def test_a_hello_with_extra_elements_decodes(self) -> None:
        """The EIP-8 Hello decodes, its additional elements ignored."""
        assert decode_hello(HELLO_WITH_EXTRA_ELEMENTS) == (
            55,
            "kneth/v0.91/plan9",
            [("eth", 61), ("mork", 22)],
        )


MAINNET_GENESIS_HASH = bytes.fromhex(
    "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
)

MAINNET_SCHEDULE = ForkSchedule(
    # Homestead, DAO, Tangerine Whistle, Spurious Dragon, Byzantium,
    # Constantinople and Petersburg (together), Istanbul, Muir Glacier,
    # Berlin, London, Arrow Glacier, Gray Glacier.
    block_numbers=(
        1150000,
        1920000,
        2463000,
        2675000,
        4370000,
        7280000,
        7280000,
        9069000,
        9200000,
        12244000,
        12965000,
        13773000,
        15050000,
    ),
    # Shanghai, Cancun, Prague, Osaka, BPO1, BPO2.
    timestamps=(
        1681338455,
        1710338135,
        1746612311,
        1764798551,
        1765290071,
        1767747671,
    ),
)

MAINNET_FORK_IDS = [
    (0, 0, "fc64ec04", 1150000),  # Unsynced
    (1149999, 0, "fc64ec04", 1150000),  # Last Frontier block
    (1150000, 0, "97c2c34c", 1920000),  # First Homestead block
    (1919999, 0, "97c2c34c", 1920000),  # Last Homestead block
    (1920000, 0, "91d1f948", 2463000),  # First DAO block
    (2462999, 0, "91d1f948", 2463000),  # Last DAO block
    (2463000, 0, "7a64da13", 2675000),  # First Tangerine block
    (2674999, 0, "7a64da13", 2675000),  # Last Tangerine block
    (2675000, 0, "3edd5b10", 4370000),  # First Spurious block
    (4369999, 0, "3edd5b10", 4370000),  # Last Spurious block
    (4370000, 0, "a00bc324", 7280000),  # First Byzantium block
    (7279999, 0, "a00bc324", 7280000),  # Last Byzantium block
    (
        7280000,
        0,
        "668db0af",
        9069000,
    ),  # Constantinople, Petersburg
    (9068999, 0, "668db0af", 9069000),  # Last Petersburg block
    (
        9069000,
        0,
        "879d6e30",
        9200000,
    ),  # First Istanbul block
    (
        9199999,
        0,
        "879d6e30",
        9200000,
    ),  # Last Istanbul block
    (9200000, 0, "e029e991", 12244000),  # First Muir Glacier block
    (12243999, 0, "e029e991", 12244000),  # Last Muir Glacier block
    (12244000, 0, "0eb440f6", 12965000),  # First Berlin block
    (12964999, 0, "0eb440f6", 12965000),  # Last Berlin block
    (12965000, 0, "b715077d", 13773000),  # First London block
    (13772999, 0, "b715077d", 13773000),  # Last London block
    (13773000, 0, "20c327fc", 15050000),  # First Arrow Glacier block
    (15049999, 0, "20c327fc", 15050000),  # Last Arrow Glacier block
    (15050000, 0, "f0afd0e3", 1681338455),  # First Gray Glacier block
    (20000000, 1681338454, "f0afd0e3", 1681338455),  # Last Gray Glacier block
    (20000000, 1681338455, "dce96c2d", 1710338135),  # First Shanghai block
    (30000000, 1710338134, "dce96c2d", 1710338135),  # Last Shanghai block
    (30000000, 1710338135, "9f3d2254", 1746612311),  # First Cancun block
    (30000000, 1746022486, "9f3d2254", 1746612311),  # Last Cancun block
    (30000000, 1746612311, "c376cf8b", 1764798551),  # First Prague block
    (30000000, 1764798550, "c376cf8b", 1764798551),  # Last Prague block
    (30000000, 1764798551, "5167e2a6", 1765290071),  # First Osaka block
    (30000000, 1765290070, "5167e2a6", 1765290071),  # Last Osaka block
    (30000000, 1765290071, "cba2a1c0", 1767747671),  # First BPO1 block
    (30000000, 1767747670, "cba2a1c0", 1767747671),  # Last BPO1 block
    (30000000, 1767747671, "07c9462e", 0),  # First BPO2 block
    (50000000, 2000000000, "07c9462e", 0),  # Future BPO2 block
]
"""
`(head number, head timestamp, fork hash, fork next)` for mainnet, from
go-ethereum's `core/forkid/forkid_test.go` (EIP-2124's own table, carried
on to BPO2).
"""

TRANSITION_GENESIS_HASH = b"\x11" * 32
"""The genesis of a transition fixture whose fork activates at t=15000."""


class TestForkId:
    """The Status fork identifier is EIP-2124's, as geth computes it."""

    @pytest.mark.parametrize(
        "head_number, head_timestamp, fork_hash, fork_next", MAINNET_FORK_IDS
    )
    def test_mainnet_fork_ids(
        self,
        head_number: int,
        head_timestamp: int,
        fork_hash: str,
        fork_next: int,
    ) -> None:
        """Every passed fork is folded in, and the next one is named."""
        assert fork_id(
            MAINNET_GENESIS_HASH,
            MAINNET_SCHEDULE,
            genesis_timestamp=0,
            head_number=head_number,
            head_timestamp=head_timestamp,
        ) == ForkId(bytes.fromhex(fork_hash), Uint(fork_next))

    @pytest.mark.parametrize(
        "identifier, encoded",
        [
            (ForkId(bytes(4), Uint(0)), "c6840000000080"),
            (
                ForkId(bytes.fromhex("deadbeef"), Uint(0xBADDCAFE)),
                "ca84deadbeef84baddcafe",
            ),
            (
                ForkId(b"\xff" * 4, Uint(2**64 - 1)),
                "ce84ffffffff88ffffffffffffffff",
            ),
        ],
    )
    def test_rlp_encoding(self, identifier: ForkId, encoded: str) -> None:
        """The EIP-2124 encoding vectors."""
        assert eth_rlp.encode(identifier).hex() == encoded

    @pytest.mark.parametrize(
        "head_timestamp, encoded",
        [
            pytest.param(14999, "c884bc4920d8823a98", id="before-the-fork"),
            pytest.param(15000, "c684597af0e280", id="at-the-fork"),
            pytest.param(30000, "c684597af0e280", id="after-the-fork"),
        ],
    )
    def test_a_transition_fixture(
        self, head_timestamp: int, encoded: str
    ) -> None:
        """
        A fork at t=15000 is the next fork until the head reaches it,
        and part of the fork hash from then on.
        """
        identifier = fork_id(
            TRANSITION_GENESIS_HASH,
            ForkSchedule(timestamps=(15000,)),
            genesis_timestamp=0,
            head_number=5,
            head_timestamp=head_timestamp,
        )
        assert eth_rlp.encode(identifier).hex() == encoded

    def test_activations_at_genesis_are_the_genesis_rule_set(self) -> None:
        """A fork at block 0 or at the genesis timestamp is no fork."""
        at_genesis = fork_id(
            TRANSITION_GENESIS_HASH,
            ForkSchedule(block_numbers=(0,), timestamps=(0, 12)),
            genesis_timestamp=12,
            head_number=5,
            head_timestamp=60,
        )
        assert at_genesis == fork_id(
            TRANSITION_GENESIS_HASH,
            GENESIS_FORK_ONLY,
            genesis_timestamp=12,
            head_number=5,
            head_timestamp=60,
        )
        assert eth_rlp.encode(at_genesis).hex() == "c684bc4920d880"


class TestStatus:
    """One Status layout since eth/69; only the declared version moves."""

    @pytest.mark.parametrize("version", sorted(ETH_PROTOCOLS))
    def test_status_declares_negotiated_version(
        self, version: EthVersion
    ) -> None:
        """The vsn field is the negotiated version, layout unchanged."""
        status = Status(
            network_id=1,
            genesis_hash=Hash(b"\xaa" * 32),
            fork_id=ForkId(b"\x00" * 4, Uint(0)),
            earliest_block=0,
            latest_block=7,
            latest_block_hash=Hash(b"\xbb" * 32),
        )
        encoded = ETH_PROTOCOLS[version].encode_status(status)
        assert _decode_status(encoded) == (version, 1, b"\xaa" * 32)
        # The layout is the seven-field eth/69 one for every version.
        fields = eth_rlp.decode(encoded)
        assert isinstance(fields, list) and len(fields) == 7


class TestGetReceipts:
    """eth/70 (EIP-7975) inserts the first-block receipt offset."""

    def test_eth69_shape(self) -> None:
        """[request-id, [hashes]] decodes without an offset."""
        payload = eth_rlp.encode([Uint(7), [b"\xcc" * 32]])
        request = ETH_PROTOCOLS[EthVersion.ETH_69].decode_get_receipts(payload)
        assert request.request_id == 7
        assert request.block_hashes == [b"\xcc" * 32]
        assert request.first_block_receipt_index is None
        assert request.describe() == "receipts for 1 hashes"

    @pytest.mark.parametrize(
        "version",
        [EthVersion.ETH_70, EthVersion.ETH_71, EthVersion.ETH_72],
    )
    def test_eth70_shape(self, version: EthVersion) -> None:
        """[request-id, firstBlockReceiptIndex, [hashes]] from eth/70."""
        payload = eth_rlp.encode([Uint(7), Uint(3), [b"\xcc" * 32]])
        request = ETH_PROTOCOLS[version].decode_get_receipts(payload)
        assert request.request_id == 7
        assert request.block_hashes == [b"\xcc" * 32]
        assert request.first_block_receipt_index == 3
        assert request.describe() == "receipts for 1 hashes from receipt 3"

    def test_wrong_shape_for_version_is_loud(self) -> None:
        """A request in the other version's shape is a protocol error."""
        eth70_shaped = eth_rlp.encode([Uint(7), Uint(3), [b"\xcc" * 32]])
        with pytest.raises(ProtocolError):
            ETH_PROTOCOLS[EthVersion.ETH_69].decode_get_receipts(eth70_shaped)
        eth69_shaped = eth_rlp.encode([Uint(7), [b"\xcc" * 32]])
        with pytest.raises(ProtocolError):
            ETH_PROTOCOLS[EthVersion.ETH_70].decode_get_receipts(eth69_shaped)

    @pytest.mark.parametrize(
        "version,encoded",
        [
            (EthVersion.ETH_69, "c201c0"),
            (EthVersion.ETH_70, "c30180c0"),
            (EthVersion.ETH_71, "c30180c0"),
            (EthVersion.ETH_72, "c30180c0"),
        ],
    )
    def test_no_receipts_answer(
        self, version: EthVersion, encoded: str
    ) -> None:
        """[1, []] up to eth/69, then [1, lastBlockIncomplete 0, []]."""
        assert ETH_PROTOCOLS[version].encode_no_receipts(1).hex() == encoded


class TestBlockAccessLists:
    """eth/71 (EIP-8159) adds the request pair; the peer always answers."""

    def test_request_decodes(self) -> None:
        """[request-id, [hashes]], the GetBlockBodies shape."""
        payload = eth_rlp.encode([Uint(9), [b"\xdd" * 32, b"\xee" * 32]])
        request_id, hashes = decode_get_block_access_lists(payload)
        assert request_id == 9
        assert hashes == [b"\xdd" * 32, b"\xee" * 32]

    def test_eth71_onward_carries_the_request(self) -> None:
        """The pair exists from eth/71 on."""
        for version, protocol in ETH_PROTOCOLS.items():
            assert protocol.has_bals is (version >= 71)


HASH_A = Hash(b"\xaa" * 32)
HASH_B = Hash(b"\xbb" * 32)


class TestTransactionGossip:
    """The four transaction gossip messages, as `caps/eth.md` shapes them."""

    def test_message_codes(self) -> None:
        """The gossip messages sit at their eth protocol offsets."""
        assert MessageCode.TRANSACTIONS == 0x12
        assert MessageCode.NEW_POOLED_TRANSACTION_HASHES == 0x18
        assert MessageCode.GET_POOLED_TRANSACTIONS == 0x19
        assert MessageCode.POOLED_TRANSACTIONS == 0x1A

    def test_transactions_round_trip(self) -> None:
        """A legacy and a typed transaction keep their canonical bytes."""
        payload = encode_transactions([LEGACY, TYPED])
        assert payload == eth_rlp.encode([eth_rlp.decode(LEGACY), TYPED])
        assert decode_transactions(payload) == [LEGACY, TYPED]

    def test_announcement_round_trip(self) -> None:
        """Types, sizes and hashes travel as three parallel lists."""
        announcements = [
            TransactionAnnouncement(transaction_type=0, size=110, hash=HASH_A),
            TransactionAnnouncement(
                transaction_type=6, size=70_000, hash=HASH_B
            ),
        ]
        payload = encode_new_pooled_transaction_hashes(announcements)
        assert payload == eth_rlp.encode(
            [
                b"\x00\x06",
                [Uint(110), Uint(70_000)],
                [bytes(HASH_A), bytes(HASH_B)],
            ]
        )
        assert decode_new_pooled_transaction_hashes(payload) == announcements

    def test_announcement_with_cell_mask(self) -> None:
        """An eth/72 announcement carries a cell mask after the lists."""
        payload = eth_rlp.encode(
            [b"\x02\x06", [Uint(110), Uint(87)], [HASH_A, HASH_B], bytes(16)]
        )
        assert decode_new_pooled_transaction_hashes(payload) == [
            TransactionAnnouncement(transaction_type=2, size=110, hash=HASH_A),
            TransactionAnnouncement(transaction_type=6, size=87, hash=HASH_B),
        ]

    def test_get_pooled_transactions_round_trip(self) -> None:
        """A request carries its identifier and the hashes asked for."""
        payload = encode_get_pooled_transactions(9, [HASH_A, HASH_B])
        assert payload == eth_rlp.encode(
            [Uint(9), [bytes(HASH_A), bytes(HASH_B)]]
        )
        assert decode_get_pooled_transactions(payload) == (9, [HASH_A, HASH_B])

    def test_pooled_transactions_round_trip(self) -> None:
        """A response carries its identifier and the transactions."""
        payload = encode_pooled_transactions(9, [TYPED, LEGACY])
        assert payload == eth_rlp.encode(
            [Uint(9), [TYPED, eth_rlp.decode(LEGACY)]]
        )
        assert decode_pooled_transactions(payload) == (9, [TYPED, LEGACY])

    def test_a_multi_byte_request_id_is_big_endian(self) -> None:
        """A response's identifier is a big-endian integer."""
        payload = eth_rlp.encode([b"\x01\x02", [TYPED]])
        assert decode_pooled_transactions(payload) == (0x0102, [TYPED])

    @pytest.mark.parametrize(
        "first_byte, legacy",
        [
            pytest.param(None, False, id="empty"),
            pytest.param(0x7F, False, id="highest-type"),
            pytest.param(0xBF, False, id="below-the-list-prefixes"),
            pytest.param(0xC0, True, id="lowest-list-prefix"),
            pytest.param(0xFF, True, id="highest-list-prefix"),
        ],
    )
    def test_a_legacy_transaction_starts_with_a_list_prefix(
        self, first_byte: int | None, legacy: bool
    ) -> None:
        """EIP-2718: an RLP list prefix, 0xc0 and up, is a legacy one."""
        transaction = b"" if first_byte is None else bytes([first_byte, 1])
        assert is_legacy_transaction(transaction) is legacy

    @pytest.mark.parametrize("kind", [bytearray, memoryview])
    def test_a_legacy_transaction_in_another_buffer_is_spliced(
        self, kind: Callable[[bytes], Any]
    ) -> None:
        """A `bytearray` or `memoryview` is told apart by its first byte."""
        assert is_legacy_transaction(kind(LEGACY)) is True
        assert is_legacy_transaction(kind(TYPED)) is False
        assert is_legacy_transaction(kind(b"")) is False
        assert encode_transactions([kind(LEGACY), TYPED]) == eth_rlp.encode(
            [eth_rlp.decode(LEGACY), TYPED]
        )

    def test_a_typed_transaction_in_a_bytearray_is_a_byte_string(self) -> None:
        """It is encoded as the same bytes are."""
        assert encode_transactions(
            [cast(bytes, bytearray(TYPED))]
        ) == eth_rlp.encode([TYPED])

    def test_a_typed_transaction_in_a_memoryview_is_left_to_rlp(self) -> None:
        """The RLP encoder takes no `memoryview`, and says so itself."""
        with pytest.raises(EncodingError):
            encode_transactions([cast(bytes, memoryview(TYPED))])

    def test_an_empty_transaction_encodes_as_an_empty_string(self) -> None:
        """
        The encoders take any bytes: a served block may hold an invalid
        transaction, and refusing it would end the serving loop.
        """
        assert encode_transactions([TYPED, b""]) == eth_rlp.encode(
            [TYPED, b""]
        )
        assert encode_pooled_transactions(1, [b""]) == bytes.fromhex(
            "c301c180"
        )

    @pytest.mark.parametrize("version", sorted(ETH_PROTOCOLS))
    def test_only_eth72_announces_with_the_cell_mask(
        self, version: EthVersion
    ) -> None:
        """From eth/72 an announcement ends with the all-zero mask."""
        announcement = TransactionAnnouncement(
            transaction_type=6, size=87, hash=HASH_A
        )
        expected: List[Any] = [b"\x06", [Uint(87)], [bytes(HASH_A)]]
        if version >= 72:
            expected.append(bytes(16))
        payload = ETH_PROTOCOLS[version].encode_new_pooled_transaction_hashes(
            [announcement]
        )
        assert payload == eth_rlp.encode(expected)

    def test_a_cell_mask_round_trip(self) -> None:
        """A mask with every bit set is carried whole, after the lists."""
        announcements = [
            TransactionAnnouncement(transaction_type=3, size=87, hash=HASH_A)
        ]
        payload = encode_new_pooled_transaction_hashes(
            announcements, cell_mask=b"\xff" * 16
        )
        assert payload == eth_rlp.encode(
            [b"\x03", [Uint(87)], [bytes(HASH_A)], b"\xff" * 16]
        )
        assert decode_new_pooled_transaction_hashes(payload) == announcements

    @pytest.mark.parametrize(
        "cell_mask",
        [
            pytest.param(b"", id="empty"),
            pytest.param(bytes(15), id="15-bytes"),
            pytest.param(bytes(17), id="17-bytes"),
            pytest.param(bytearray(16), id="bytearray-of-16"),
            pytest.param(memoryview(bytes(16)), id="memoryview-of-16"),
            pytest.param([0] * 16, id="list-of-16"),
            pytest.param((0,) * 16, id="tuple-of-16"),
            pytest.param("0" * 16, id="str-of-16"),
        ],
    )
    def test_only_16_bytes_are_encoded_as_a_cell_mask(
        self, cell_mask: Any
    ) -> None:
        """The encoder writes nothing its decoder would refuse."""
        with pytest.raises(ValueError, match="16 bytes"):
            encode_new_pooled_transaction_hashes([], cell_mask=cell_mask)

    @pytest.mark.parametrize(
        "payload, request_id",
        [
            pytest.param(
                eth_rlp.encode([b"\x01\x02", [b""]]), 0x0102, id="malformed"
            ),
            pytest.param(b"\xff", None, id="undecodable"),
            pytest.param(eth_rlp.encode(b"\x07"), None, id="not-a-list"),
            pytest.param(eth_rlp.encode([]), None, id="empty-list"),
            pytest.param(eth_rlp.encode([[b"\x07"]]), None, id="list-id"),
            pytest.param(
                eth_rlp.encode([b"\x00\x07"]), None, id="leading-zero-id"
            ),
        ],
    )
    def test_the_request_id_of_a_malformed_reply(
        self, payload: bytes, request_id: int | None
    ) -> None:
        """It is read when that much decodes, and never guessed."""
        assert peek_request_id(payload) == request_id

    def test_a_malformed_request_names_its_message(self) -> None:
        """The error says which message could not be decoded."""
        with pytest.raises(ProtocolError, match="GetPooledTransactions"):
            decode_get_pooled_transactions(b"\xff")


HASH_LIST_SHAPES = {
    "not-a-list": eth_rlp.encode(b"\x01" * 33),
    "one-element": eth_rlp.encode([Uint(1)]),
    "three-elements": eth_rlp.encode([Uint(1), [b"\x11" * 32], b""]),
    "list-request-id": eth_rlp.encode([[b"\x01"], [b"\x11" * 32]]),
    "leading-zero-request-id": eth_rlp.encode([b"\x00\x01", [b"\x11" * 32]]),
    "list-hash": eth_rlp.encode([Uint(1), [[b"\x11" * 32]]]),
    "long-hash": eth_rlp.encode([Uint(1), [b"\x11" * 33]]),
    "short-hash": eth_rlp.encode([Uint(1), [b"\x11" * 32, b"\x11" * 3]]),
    "byte-string-hashes": eth_rlp.encode([Uint(1), b"\x03\x02"]),
    "empty-string-hashes": eth_rlp.encode([Uint(1), b""]),
    "trailing-bytes": eth_rlp.encode([Uint(1), [b"\x11" * 32]]) + b"\x00",
}
"""Shapes `decode_to` refuses for a `[request-id, [hash, ...]]` request."""

HEADERS_QUERY = (Uint(1), Uint(1), b"", b"")
"""A well formed GetBlockHeaders query: origin 1, one header, forward."""

MALFORMED_ANNOUNCEMENTS: Dict[str, List[Any]] = {
    "two-lists": [b"\x06", [Uint(1)]],
    "cell-mask-list": [b"\x06", [Uint(1)], [HASH_A], [bytes(16)]],
    "cell-mask-list-of-16": [b"\x06", [Uint(1)], [HASH_A], [b""] * 16],
    "cell-mask-short": [b"\x06", [Uint(1)], [HASH_A], bytes(15)],
    "cell-mask-long": [b"\x06", [Uint(1)], [HASH_A], bytes(17)],
    "cell-mask-empty": [b"\x06", [Uint(1)], [HASH_A], b""],
    "five-items": [b"\x06", [Uint(1)], [HASH_A], bytes(16), b""],
    "types-list": [[Uint(6)], [Uint(1)], [HASH_A]],
    "extra-type": [b"\x06\x06", [Uint(1)], [HASH_A]],
    "missing-size": [b"\x06", [], [HASH_A]],
    "short-hash": [b"\x06", [Uint(1)], [b"\xaa" * 31]],
    "size-leading-zero": [b"\x06", [b"\x00\x01"], [HASH_A]],
    "size-list": [b"\x06", [[Uint(1)]], [HASH_A]],
    "missing-hash": [b"\x06", [Uint(1)], []],
    "extra-hash": [b"\x06", [Uint(1)], [HASH_A, HASH_B]],
    "long-hash": [b"\x06", [Uint(1)], [b"\xaa" * 33]],
    "hash-list-of-32": [b"\x06", [Uint(1)], [[b""] * 32]],
    "sizes-not-a-list": [b"", b"", []],
    "hashes-not-a-list": [b"", [], b""],
}
"""NewPooledTransactionHashes fields whose lists do not line up."""

MALFORMED_POOLED_TRANSACTIONS: Dict[str, List[Any]] = {
    "no-transactions": [Uint(1)],
    "identifier-list": [[Uint(1)], [TYPED]],
    "identifier-leading-zero": [b"\x00\x01", [TYPED]],
    "transactions-not-a-list": [Uint(1), TYPED],
    "three-elements": [Uint(1), [TYPED], b""],
}
"""PooledTransactions fields of the wrong shape."""

MALFORMED_MESSAGES = [
    *(
        pytest.param(decode, payload, id=f"{name}-{shape}")
        for name, decode in (
            ("bodies", decode_get_block_bodies),
            ("bals", decode_get_block_access_lists),
            ("get-pooled", decode_get_pooled_transactions),
        )
        for shape, payload in HASH_LIST_SHAPES.items()
    ),
    pytest.param(
        ETH_PROTOCOLS[EthVersion.ETH_69].decode_get_receipts,
        eth_rlp.encode([Uint(1), b"\x03\x02"]),
        id="receipts-eth69-byte-string-hashes",
    ),
    pytest.param(
        ETH_PROTOCOLS[EthVersion.ETH_70].decode_get_receipts,
        eth_rlp.encode([Uint(1), Uint(0), b"\x03\x02"]),
        id="receipts-eth70-byte-string-hashes",
    ),
    pytest.param(
        decode_hello,
        eth_rlp.encode(
            [Uint(5), b"peer/v0", b"\x03\x02", Uint(0), b"\x01" * 64]
        ),
        id="hello-byte-string-capabilities",
    ),
    pytest.param(
        decode_hello,
        eth_rlp.encode([Uint(5), b"peer/v0", []])[:-1],
        id="hello-truncated",
    ),
    pytest.param(
        decode_hello,
        eth_rlp.encode([Uint(5), b"peer/v0", []]) + b"\x00",
        id="hello-trailing-bytes",
    ),
    *(
        pytest.param(decode_get_block_headers, payload, id=f"headers-{name}")
        for name, payload in {
            "undecodable": b"\xff\x00",
            "truncated": eth_rlp.encode([Uint(1), HEADERS_QUERY])[:-1],
            "trailing-bytes": eth_rlp.encode([Uint(1), HEADERS_QUERY])
            + b"\x00",
            "leading-zero-request-id": eth_rlp.encode(
                [b"\x00\x01", HEADERS_QUERY]
            ),
            "leading-zero-origin-number": eth_rlp.encode(
                [Uint(1), [b"\x00\x01", Uint(1), b"", b""]]
            ),
            "leading-zero-amount": eth_rlp.encode(
                [Uint(1), [Uint(1), b"\x00\x05", b"", b""]]
            ),
            "zero-byte-skip": eth_rlp.encode(
                [Uint(1), [Uint(1), Uint(1), b"\x00", b""]]
            ),
            "reverse-two": eth_rlp.encode(
                [Uint(1), [Uint(1), Uint(1), b"", Uint(2)]]
            ),
            "zero-byte-reverse": eth_rlp.encode(
                [Uint(1), [Uint(1), Uint(1), b"", b"\x00"]]
            ),
        }.items()
    ),
    *(
        pytest.param(decode_transactions, payload, id=f"transactions-{name}")
        for name, payload in {
            "undecodable": b"\xff",
            "not-a-list": eth_rlp.encode(b"\x01"),
            "empty-typed-transaction": eth_rlp.encode([b""]),
        }.items()
    ),
    *(
        pytest.param(
            decode_new_pooled_transaction_hashes,
            eth_rlp.encode(fields),
            id=f"announcement-{name}",
        )
        for name, fields in MALFORMED_ANNOUNCEMENTS.items()
    ),
    *(
        pytest.param(
            decode_pooled_transactions,
            eth_rlp.encode(fields),
            id=f"pooled-{name}",
        )
        for name, fields in MALFORMED_POOLED_TRANSACTIONS.items()
    ),
]
"""
Every message shape a decoder must refuse. GetBlockHeaders refuses what
geth's decoder refuses: undecodable or trailing input, a non-canonical
integer, or a `reverse` flag other than 0 or 1.
"""


class TestMalformedRequests:
    """A request of the wrong shape is refused, never misread."""

    @pytest.mark.parametrize("decode, payload", MALFORMED_MESSAGES)
    def test_a_malformed_message_is_refused(
        self, decode: Callable[[bytes], Any], payload: bytes
    ) -> None:
        """The decoder raises `ProtocolError` rather than misread it."""
        with pytest.raises(ProtocolError):
            decode(payload)

    @pytest.mark.parametrize(
        "decode",
        [
            decode_get_block_bodies,
            decode_get_block_access_lists,
            decode_transactions,
            decode_new_pooled_transaction_hashes,
            decode_get_pooled_transactions,
            decode_pooled_transactions,
        ],
    )
    def test_no_depth_of_nesting_escapes_as_another_error(
        self, decode: Callable[[bytes], Any]
    ) -> None:
        """
        Lists nested past what the RLP library can recurse into, to
        decode or to encode a legacy transaction again, are refused.
        """
        limit = sys.getrecursionlimit()
        # Encoding fails from a shallower depth than decoding does; the
        # step is small enough to land between the two.
        step = limit // 16
        nested = b"\xc0"
        escaped = []
        for depth in range(1, limit + 1):
            nested = encode_list([nested])
            if depth % step:
                continue
            try:
                decode(nested)
            except ProtocolError:
                pass
            except Exception as error:
                # Named here, not raised: pytest takes minutes to render
                # a traceback through thousands of nested lists.
                escaped.append((depth, type(error).__name__))
        assert escaped == []

    def test_requested_hashes_decode_as_hashes(self) -> None:
        """Requested hashes are block hashes from the decoder on."""
        payload = eth_rlp.encode([Uint(1), [b"\x11" * 32]])
        _, hashes = decode_get_block_bodies(payload)
        assert hashes == [Hash(b"\x11" * 32)]
        assert all(isinstance(block_hash, Hash) for block_hash in hashes)

    def test_a_hash_origin_may_start_with_a_zero_byte(self) -> None:
        """Only integers are canonical; a 32-byte hash is read whole."""
        origin = b"\x00" + b"\x11" * 31
        request = decode_get_block_headers(
            eth_rlp.encode([Uint(7), [origin, Uint(3), Uint(1), Uint(1)]])
        )
        assert request.origin_hash == Hash(origin)
        assert request.origin_number is None
        assert (request.request_id, request.amount, request.skip) == (7, 3, 1)
        assert request.reverse is True
