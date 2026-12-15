"""Tests unitaires du parseur d'en-tête OSPF (src/ospf_parser.py)."""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.errors import OspfParsingError
from src.ospf_parser import (
    AUTH_TYPE_MD5,
    AUTH_TYPE_NONE,
    AUTH_TYPE_SIMPLE,
    decode_simple_password,
    parse_ospf_packet,
)
from tests.pcap_builder import build_md5_auth_packet, build_simple_auth_packet


def test_parse_simple_password_packet():
    raw = build_simple_auth_packet(b"pass1234", router_id="1.1.1.1")
    info = parse_ospf_packet(raw)

    assert info.auth_type == AUTH_TYPE_SIMPLE
    assert info.router_id == "1.1.1.1"
    assert decode_simple_password(info.simple_password) == "pass1234"


def test_parse_simple_password_short_password_strips_padding():
    raw = build_simple_auth_packet(b"abc", router_id="1.1.1.1")
    info = parse_ospf_packet(raw)
    assert decode_simple_password(info.simple_password) == "abc"


def test_parse_md5_packet_extracts_salt_digest_keyid_seq():
    raw = build_md5_auth_packet("test1234", key_id=5, sequence=0xDEADBEEF, router_id="2.2.2.2")
    info = parse_ospf_packet(raw)

    assert info.auth_type == AUTH_TYPE_MD5
    assert info.router_id == "2.2.2.2"
    assert info.key_id == 5
    assert info.sequence == 0xDEADBEEF
    assert info.auth_data_len == 16
    assert len(info.digest) == 16
    assert info.salt == raw[: info.packet_length]

    # Vérifie que le digest correspond bien à MD5(salt || password[:16])
    expected = hashlib.md5(info.salt + b"test1234".ljust(16, b"\x00")).digest()
    assert info.digest == expected


def test_parse_no_auth_packet():
    raw = build_simple_auth_packet(b"\x00" * 8)
    # Reconstruit avec autype=0 en modifiant directement les octets
    raw = bytearray(raw)
    raw[14:16] = (0).to_bytes(2, "big")
    info = parse_ospf_packet(bytes(raw))
    assert info.auth_type == AUTH_TYPE_NONE


def test_parse_too_short_packet_raises():
    with pytest.raises(OspfParsingError):
        parse_ospf_packet(b"\x02\x01\x00")


def test_parse_truncated_md5_digest_raises():
    raw = build_md5_auth_packet("test1234")
    truncated = raw[:-10]  # on coupe une partie du digest
    with pytest.raises(OspfParsingError):
        parse_ospf_packet(truncated)


def test_parse_inconsistent_packet_length_raises():
    raw = bytearray(build_simple_auth_packet(b"pass1234"))
    raw[2:4] = (5).to_bytes(2, "big")  # trop petit pour contenir l'en-tête
    with pytest.raises(OspfParsingError):
        parse_ospf_packet(bytes(raw))


def test_parse_unknown_auth_type_raises():
    raw = bytearray(build_simple_auth_packet(b"pass1234"))
    raw[14:16] = (99).to_bytes(2, "big")
    with pytest.raises(OspfParsingError):
        parse_ospf_packet(bytes(raw))
