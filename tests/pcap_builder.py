"""Utilitaires de test : construction de paquets OSPF bruts et de pcaps.

Ne contient pas de tests (pas de préfixe test_) : pytest ne le collecte pas,
mais les modules de test l'importent pour fabriquer des données réalistes.

scapy.contrib.ospf.OSPF_Hdr ne sait pas construire le trailer de digest
MD5 (cf. son TODO), donc on construit les octets d'en-tête/corps OSPF à la
main avec struct, conformément à la RFC 2328, puis on les encapsule dans
Ether()/IP(proto=89)/Raw(...) pour écrire un pcap exploitable par scapy.
"""

from __future__ import annotations

import hashlib
import struct


def build_hello_body() -> bytes:
    """Corps minimal d'un paquet OSPF Hello (20 octets, RFC 2328 A.3.2)."""
    return struct.pack(
        "!4sHBBI4s4s",
        bytes([255, 255, 255, 0]),  # network mask
        10,  # hello interval
        0x02,  # options
        1,  # router priority
        40,  # router dead interval
        bytes([0, 0, 0, 0]),  # designated router
        bytes([0, 0, 0, 0]),  # backup designated router
    )


def build_ospf_header(
    ospf_type: int,
    packet_length: int,
    router_id: str,
    area_id: str,
    autype: int,
    auth_field: bytes,
) -> bytes:
    """Construit les 24 octets fixes de l'en-tête OSPF."""
    rid_bytes = bytes(int(x) for x in router_id.split("."))
    area_bytes = bytes(int(x) for x in area_id.split("."))
    header = struct.pack(
        "!BBH4s4sHH",
        2,  # version
        ospf_type,
        packet_length,
        rid_bytes,
        area_bytes,
        0,  # checksum (non vérifié par l'outil)
        autype,
    )
    return header + auth_field


def build_simple_auth_packet(password: bytes, router_id: str = "1.1.1.1") -> bytes:
    """Paquet OSPF Hello avec authentification type 1 (mot de passe simple)."""
    body = build_hello_body()
    packet_length = 24 + len(body)
    auth_field = password.ljust(8, b"\x00")[:8]
    header = build_ospf_header(
        ospf_type=1,
        packet_length=packet_length,
        router_id=router_id,
        area_id="0.0.0.0",
        autype=1,
        auth_field=auth_field,
    )
    return header + body


def build_md5_auth_packet(
    password: str,
    key_id: int = 1,
    sequence: int = 0x12345678,
    router_id: str = "2.2.2.2",
    digest_len: int = 16,
    corrupt_digest: bool = False,
) -> bytes:
    """Paquet OSPF Hello avec authentification type 2 (crypto MD5).

    Reproduit l'algorithme de src/net_md5_fmt_plug.c (format John 'net-md5') :
    digest = MD5(salt || mot_de_passe tronqué/complété à 16 octets).
    """
    body = build_hello_body()
    packet_length = 24 + len(body)
    auth_field = struct.pack("!HBBI", 0, key_id, digest_len, sequence)
    header = build_ospf_header(
        ospf_type=1,
        packet_length=packet_length,
        router_id=router_id,
        area_id="0.0.0.0",
        autype=2,
        auth_field=auth_field,
    )
    salt = header + body
    assert len(salt) == packet_length

    padded_password = password.encode("utf-8")[:16].ljust(16, b"\x00")
    digest = hashlib.md5(salt + padded_password).digest()[:digest_len]
    if corrupt_digest:
        digest = bytes([digest[0] ^ 0xFF]) + digest[1:]

    return salt + digest


def write_sample_pcap(path: str, extra_non_ospf: bool = True) -> None:
    """Écrit un pcap contenant un paquet type 1, un paquet type 2, et optionnellement du bruit."""
    from scapy.all import Ether, IP, Raw, UDP, wrpcap

    packets = []

    raw_simple = build_simple_auth_packet(b"pass1234")
    packets.append(Ether() / IP(src="10.0.0.1", dst="224.0.0.5", proto=89) / Raw(load=raw_simple))

    raw_md5 = build_md5_auth_packet("test1234")
    packets.append(Ether() / IP(src="10.0.0.2", dst="224.0.0.5", proto=89) / Raw(load=raw_md5))

    if extra_non_ospf:
        packets.append(Ether() / IP(src="10.0.0.3", dst="10.0.0.4") / UDP(sport=1234, dport=53))

    wrpcap(path, packets)
