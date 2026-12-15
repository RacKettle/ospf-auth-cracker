"""Tests de lecture de capture et extraction des paquets OSPF (src/pcap_reader.py)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.errors import CaptureFileError
from src.ospf_parser import AUTH_TYPE_MD5, AUTH_TYPE_SIMPLE, parse_ospf_packet
from src.pcap_reader import extract_ospf_raw_packets, validate_capture_path
from tests.pcap_builder import write_sample_pcap


def test_extract_ospf_raw_packets_from_sample_pcap(tmp_path):
    pcap_path = tmp_path / "sample.pcap"
    write_sample_pcap(str(pcap_path))

    raw_packets = extract_ospf_raw_packets(str(pcap_path))

    assert len(raw_packets) == 2  # le paquet UDP non-OSPF doit être filtré

    parsed = [parse_ospf_packet(r) for r in raw_packets]
    auth_types = sorted(p.auth_type for p in parsed)
    assert auth_types == [AUTH_TYPE_SIMPLE, AUTH_TYPE_MD5]


def test_extract_ospf_raw_packets_no_ospf(tmp_path):
    pcap_path = tmp_path / "noospf.pcap"
    write_sample_pcap(str(pcap_path), extra_non_ospf=True)

    # Capture valide mais on vérifie juste que le paquet non-OSPF est bien ignoré
    # en comptant via un pcap qui ne contient QUE du non-OSPF
    from scapy.all import Ether, IP, UDP, wrpcap

    only_udp_path = tmp_path / "udp_only.pcap"
    wrpcap(str(only_udp_path), [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP()])

    raw_packets = extract_ospf_raw_packets(str(only_udp_path))
    assert raw_packets == []


def test_validate_capture_path_missing_file():
    with pytest.raises(CaptureFileError):
        validate_capture_path("/chemin/inexistant/capture.pcap")


def test_validate_capture_path_wrong_extension(tmp_path):
    bad_file = tmp_path / "capture.txt"
    bad_file.write_text("not a pcap")
    with pytest.raises(CaptureFileError):
        validate_capture_path(str(bad_file))


def test_validate_capture_path_directory_not_file(tmp_path):
    with pytest.raises(CaptureFileError):
        validate_capture_path(str(tmp_path))
