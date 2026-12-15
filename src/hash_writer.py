"""Construction des lignes de hash au format John the Ripper 'net-md5'.

Format attendu par John (format label "net-md5", voir
src/net_md5_fmt_plug.c du dépôt openwall/john, branche bleeding-jumbo) :

    $netmd5$<salt_hex>$<digest_hex>

où :
  - salt_hex  = octets bruts du paquet OSPF (en-tête + corps, "packet
                length" octets), encodés en hexadécimal ;
  - digest_hex = le digest MD5 (16 octets) transmis juste après le
                 paquet, encodé en hexadécimal.

L'algorithme vérifié par John est : MD5(salt || mot_de_passe_sur_16_octets)
où le mot de passe est tronqué ou complété par des zéros à 16 octets.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List

from .ospf_parser import OspfAuthInfo

JOHN_FORMAT_TAG = "$netmd5$"
JOHN_FORMAT_LABEL = "net-md5"


def build_netmd5_line(info: OspfAuthInfo) -> str:
    """Construit une ligne de hash John à partir d'un paquet OSPF type 2 (MD5)."""
    if info.salt is None or info.digest is None:
        raise ValueError(
            "L'info OSPF fournie ne contient pas de salt/digest MD5 "
            "(paquet non authentifié par crypto MD5 ?)"
        )
    salt_hex = info.salt.hex()
    digest_hex = info.digest.hex()
    return f"{JOHN_FORMAT_TAG}{salt_hex}${digest_hex}"


def write_hash_file(path: str, infos: Iterable[OspfAuthInfo]) -> int:
    """Écrit les lignes de hash net-md5 (dédupliquées) dans un fichier.

    Retourne le nombre de lignes distinctes écrites.
    """
    lines: List[str] = []
    seen = set()
    for info in infos:
        line = build_netmd5_line(info)
        if line not in seen:
            seen.add(line)
            lines.append(line)

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)
