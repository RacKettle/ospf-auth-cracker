"""Analyse de l'en-tête OSPF et extraction des informations d'authentification.

Format de l'en-tête OSPF (RFC 2328, section A.3.1), 24 octets fixes :

    offset  taille  champ
    0       1       version
    1       1       type
    2       2       packet length (longueur du paquet OSPF, header inclus)
    4       4       router id
    8       4       area id
    12      2       checksum
    14      2       autype (0 = aucune, 1 = mot de passe simple, 2 = crypto MD5)
    16      8       champ d'authentification, dont l'interprétation dépend d'autype :
                       - autype == 1 : 8 octets de mot de passe en clair
                       - autype == 2 : reserved(2) + key_id(1) + auth_data_len(1) + seq(4)

Pour autype == 2, le digest MD5 (16 octets habituellement) n'est PAS inclus
dans "packet length" : il est ajouté juste après les "packet length" premiers
octets du paquet, comme un trailer (RFC 2328, D.4.3).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from .errors import OspfParsingError

OSPF_HEADER_LEN = 24

AUTH_TYPE_NONE = 0
AUTH_TYPE_SIMPLE = 1
AUTH_TYPE_MD5 = 2


@dataclass
class OspfAuthInfo:
    """Résultat de l'analyse d'un paquet OSPF au regard de son authentification."""

    auth_type: int
    router_id: str
    area_id: str
    ospf_type: int
    packet_length: int
    # Type 1 (simple password)
    simple_password: Optional[bytes] = None
    # Type 2 (crypto MD5)
    key_id: Optional[int] = None
    auth_data_len: Optional[int] = None
    sequence: Optional[int] = None
    digest: Optional[bytes] = None
    salt: Optional[bytes] = None


def _ip_to_str(raw4: bytes) -> str:
    return ".".join(str(b) for b in raw4)


def parse_ospf_packet(raw: bytes) -> OspfAuthInfo:
    """Analyse un paquet OSPF brut (octets de la charge utile IP).

    Lève OspfParsingError si le paquet est trop court pour contenir un
    en-tête OSPF complet, ou si ses champs sont manifestement incohérents.
    """
    if len(raw) < OSPF_HEADER_LEN:
        raise OspfParsingError(
            f"Paquet OSPF trop court ({len(raw)} octets, {OSPF_HEADER_LEN} attendus minimum)"
        )

    version, ospf_type = raw[0], raw[1]
    packet_length = struct.unpack("!H", raw[2:4])[0]
    router_id = _ip_to_str(raw[4:8])
    area_id = _ip_to_str(raw[8:12])
    autype = struct.unpack("!H", raw[14:16])[0]

    if packet_length < OSPF_HEADER_LEN:
        raise OspfParsingError(
            f"Champ 'packet length' incohérent dans l'en-tête OSPF : {packet_length}"
        )

    info = OspfAuthInfo(
        auth_type=autype,
        router_id=router_id,
        area_id=area_id,
        ospf_type=ospf_type,
        packet_length=packet_length,
    )

    if autype == AUTH_TYPE_NONE:
        return info

    if autype == AUTH_TYPE_SIMPLE:
        info.simple_password = raw[16:24]
        return info

    if autype == AUTH_TYPE_MD5:
        auth_data_len = raw[19]
        sequence = struct.unpack("!I", raw[20:24])[0]
        info.key_id = raw[18]
        info.auth_data_len = auth_data_len
        info.sequence = sequence

        if packet_length > len(raw):
            raise OspfParsingError(
                "Le paquet capturé est tronqué : 'packet length' "
                f"({packet_length}) dépasse les octets disponibles ({len(raw)})."
            )

        digest_start = packet_length
        digest_end = digest_start + auth_data_len
        if digest_end > len(raw):
            raise OspfParsingError(
                "Digest MD5 incomplet : octets insuffisants après le paquet OSPF "
                f"(attendu {auth_data_len} octets à partir de l'offset {digest_start})."
            )

        info.salt = raw[:packet_length]
        info.digest = raw[digest_start:digest_end]
        return info

    raise OspfParsingError(f"Type d'authentification OSPF inconnu : {autype}")


def decode_simple_password(password_bytes: bytes) -> str:
    """Décode le mot de passe en clair du type d'authentification 'simple'.

    Les octets non utilisés sont remplis de zéros (padding) par
    l'émetteur ; on les retire avant affichage. Le décodage utilise
    latin-1 car le format ne garantit pas d'encodage texte particulier.
    """
    stripped = password_bytes.rstrip(b"\x00")
    return stripped.decode("latin-1", errors="replace")
