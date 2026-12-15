"""Lecture d'une capture réseau et extraction des paquets OSPF bruts.

OSPF est transporté directement au-dessus d'IP (protocole IP numéro 89,
sans couche TCP/UDP). On s'appuie sur scapy pour parser les en-têtes
Ethernet/IP et récupérer les octets bruts de la charge utile OSPF, car
scapy ne décode pas entièrement le "trailer" MD5 des paquets OSPF
authentifiés (voir TODO dans scapy.contrib.ospf.OSPF_Hdr) : on travaille
donc nous-mêmes sur les octets bruts dans ospf_parser.py.
"""

from __future__ import annotations

import os
from typing import List

from .errors import CaptureFileError, ScapyNotInstalledError

OSPF_IP_PROTOCOL = 89


def _import_scapy():
    try:
        from scapy.all import IP, IPv6, rdpcap  # noqa: WPS433 (import local volontaire)
    except ImportError as exc:  # pragma: no cover - dépend de l'environnement
        raise ScapyNotInstalledError(
            "Le paquet Python 'scapy' n'est pas installé. "
            "Installez-le avec : pip install -r requirements.txt"
        ) from exc
    return IP, IPv6, rdpcap


def validate_capture_path(path: str) -> None:
    """Vérifie que le fichier de capture existe, est un fichier et est lisible."""
    if not os.path.exists(path):
        raise CaptureFileError(f"Fichier de capture introuvable : {path}")
    if not os.path.isfile(path):
        raise CaptureFileError(f"Le chemin indiqué n'est pas un fichier : {path}")
    if not os.access(path, os.R_OK):
        raise CaptureFileError(f"Fichier de capture illisible (permissions) : {path}")
    lower = path.lower()
    if not (lower.endswith(".pcap") or lower.endswith(".pcapng") or lower.endswith(".cap")):
        raise CaptureFileError(
            f"Extension non reconnue pour une capture réseau : {path} "
            "(attendu : .pcap, .pcapng ou .cap)"
        )


def extract_ospf_raw_packets(path: str) -> List[bytes]:
    """Lit la capture et retourne la liste des charges utiles IP (protocole 89).

    Chaque élément retourné correspond aux octets bruts de la charge utile
    IP d'un paquet OSPF (en-tête OSPF + corps + éventuel trailer
    d'authentification), tels que capturés sur le câble.
    """
    validate_capture_path(path)
    IP, IPv6, rdpcap = _import_scapy()

    try:
        packets = rdpcap(path)
    except Exception as exc:  # scapy lève des exceptions variées selon le format
        raise CaptureFileError(
            f"Impossible de lire la capture '{path}' (fichier corrompu ou format non supporté) : {exc}"
        ) from exc

    raw_payloads: List[bytes] = []
    for pkt in packets:
        ip_layer = None
        if pkt.haslayer(IP) and pkt[IP].proto == OSPF_IP_PROTOCOL:
            ip_layer = pkt[IP]
        elif pkt.haslayer(IPv6) and pkt[IPv6].nh == OSPF_IP_PROTOCOL:
            ip_layer = pkt[IPv6]
        if ip_layer is None:
            continue
        raw_payloads.append(bytes(ip_layer.payload))

    return raw_payloads
