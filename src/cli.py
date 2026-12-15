"""Interface en ligne de commande d'ospf-auth-cracker.

Usage légal uniquement : cette capture doit provenir de votre propre
laboratoire ou d'un CTF/pentest autorisé. Voir README.md.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from .errors import OspfCrackerError
from .hash_writer import write_hash_file
from .john_runner import find_john, resolve_wordlist, run_john_crack, run_john_show
from .ospf_parser import (
    AUTH_TYPE_MD5,
    AUTH_TYPE_NONE,
    AUTH_TYPE_SIMPLE,
    OspfAuthInfo,
    decode_simple_password,
    parse_ospf_packet,
)
from .pcap_reader import extract_ospf_raw_packets


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ospf-auth-cracker",
        description=(
            "Extrait les hashs d'authentification OSPF (MD5) d'une capture "
            "réseau et les soumet à John the Ripper. Usage légal uniquement : "
            "capture issue de votre propre lab ou d'un CTF/pentest autorisé."
        ),
    )
    parser.add_argument("capture", help="Fichier de capture .pcap / .pcapng")
    parser.add_argument(
        "--wordlist",
        default=None,
        help="Chemin vers la wordlist (défaut : rockyou.txt si présent)",
    )
    parser.add_argument(
        "--output",
        default="ospf_hashes.txt",
        help="Fichier de sortie pour les hashs au format John (défaut : ospf_hashes.txt)",
    )
    parser.add_argument(
        "--john-path",
        default=None,
        help="Chemin vers le binaire John the Ripper (défaut : recherche dans le PATH)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Prépare le fichier de hashs sans lancer John the Ripper",
    )
    return parser


def _classify_packets(raw_packets: List[bytes]) -> tuple:
    """Analyse chaque paquet OSPF brut et classe les résultats.

    Retourne (simple_infos, md5_infos, none_count, parse_errors).
    """
    simple_infos: List[OspfAuthInfo] = []
    md5_infos: List[OspfAuthInfo] = []
    none_count = 0
    parse_errors: List[str] = []

    for raw in raw_packets:
        try:
            info = parse_ospf_packet(raw)
        except OspfCrackerError as exc:
            parse_errors.append(str(exc))
            continue

        if info.auth_type == AUTH_TYPE_NONE:
            none_count += 1
        elif info.auth_type == AUTH_TYPE_SIMPLE:
            simple_infos.append(info)
        elif info.auth_type == AUTH_TYPE_MD5:
            md5_infos.append(info)

    return simple_infos, md5_infos, none_count, parse_errors


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        raw_packets = extract_ospf_raw_packets(args.capture)
        if not raw_packets:
            print(
                f"Aucun paquet OSPF (IP protocole 89) trouvé dans {args.capture}",
                file=sys.stderr,
            )
            return 1

        simple_infos, md5_infos, none_count, parse_errors = _classify_packets(raw_packets)

        print(f"{len(raw_packets)} paquet(s) OSPF trouvé(s).")
        if none_count:
            print(f"  - {none_count} sans authentification (type 0)")
        if parse_errors:
            print(f"  - {len(parse_errors)} paquet(s) ignoré(s) (malformés) :", file=sys.stderr)
            for err in parse_errors:
                print(f"      {err}", file=sys.stderr)

        if simple_infos:
            print(f"\n[Type 1 - mot de passe simple] {len(simple_infos)} paquet(s) :")
            for info in simple_infos:
                pwd = decode_simple_password(info.simple_password)
                print(
                    f"  routeur {info.router_id} (area {info.area_id}) -> mot de passe en clair : {pwd!r}"
                )

        if not md5_infos:
            print("\nAucune authentification MD5 (type 2) à soumettre à John.")
            return 0

        print(f"\n[Type 2 - authentification MD5] {len(md5_infos)} paquet(s) :")
        for info in md5_infos:
            print(
                f"  routeur {info.router_id} (area {info.area_id}) -> "
                f"key_id={info.key_id}, digest_len={info.auth_data_len}, seq={info.sequence}"
            )

        nb_written = write_hash_file(args.output, md5_infos)
        print(f"\n{nb_written} ligne(s) de hash net-md5 écrite(s) dans {args.output}")

        if args.dry_run:
            print("Mode --dry-run : John the Ripper n'est pas lancé.")
            return 0

        john_path = find_john(args.john_path)
        wordlist = resolve_wordlist(args.wordlist)

        print(f"\nLancement de John the Ripper (wordlist={wordlist})...")
        crack_result = run_john_crack(args.output, wordlist, john_path)
        print(crack_result.stdout)
        if crack_result.returncode != 0 and crack_result.stderr:
            print(crack_result.stderr, file=sys.stderr)

        show_result = run_john_show(args.output, john_path)
        print("\nRésultats (john --show) :")
        print(show_result.stdout)

        return 0

    except OspfCrackerError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
