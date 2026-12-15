"""Tests unitaires de la génération du fichier de hash John (src/hash_writer.py)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.hash_writer import JOHN_FORMAT_TAG, build_netmd5_line, write_hash_file
from src.ospf_parser import parse_ospf_packet
from tests.pcap_builder import build_md5_auth_packet, build_simple_auth_packet


def test_build_netmd5_line_format():
    raw = build_md5_auth_packet("test1234")
    info = parse_ospf_packet(raw)

    line = build_netmd5_line(info)

    assert line.startswith(JOHN_FORMAT_TAG)
    salt_hex, digest_hex = line[len(JOHN_FORMAT_TAG):].split("$")
    assert salt_hex == info.salt.hex()
    assert digest_hex == info.digest.hex()
    assert len(digest_hex) == 32  # 16 octets en hexa


def test_build_netmd5_line_rejects_non_md5_info():
    raw = build_simple_auth_packet(b"pass1234")
    info = parse_ospf_packet(raw)
    with pytest.raises(ValueError):
        build_netmd5_line(info)


def test_write_hash_file_creates_file_and_dedupes(tmp_path):
    raw1 = build_md5_auth_packet("test1234", router_id="2.2.2.2")
    raw2 = build_md5_auth_packet("test1234", router_id="2.2.2.2")  # identique -> doublon
    raw3 = build_md5_auth_packet("other", router_id="3.3.3.3", sequence=0x1)

    infos = [parse_ospf_packet(raw1), parse_ospf_packet(raw2), parse_ospf_packet(raw3)]

    out_file = tmp_path / "subdir" / "hashes.txt"
    count = write_hash_file(str(out_file), infos)

    assert count == 2  # raw1 et raw2 produisent la même ligne
    content = out_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(content) == 2
    for line in content:
        assert line.startswith("$netmd5$")


def test_write_hash_file_empty_infos(tmp_path):
    out_file = tmp_path / "hashes.txt"
    count = write_hash_file(str(out_file), [])
    assert count == 0
    assert out_file.read_text(encoding="utf-8") == ""
