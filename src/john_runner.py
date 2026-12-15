"""Exécution de John the Ripper sur le fichier de hashs net-md5.

Toutes les invocations passent par subprocess avec une liste d'arguments
(jamais shell=True), et un timeout réseau/processus est appliqué pour
éviter un blocage indéfini.
"""

from __future__ import annotations

import shutil
import subprocess
from typing import List, Optional

from .errors import JohnNotFoundError, WordlistError
from .hash_writer import JOHN_FORMAT_LABEL

DEFAULT_ROCKYOU_CANDIDATES = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/opt/rockyou.txt",
]

JOHN_TIMEOUT_SECONDS = 3600


def find_john(john_path: Optional[str] = None) -> str:
    """Localise le binaire John the Ripper.

    Si john_path est fourni, il est utilisé tel quel (doit exister et être
    exécutable). Sinon, recherche 'john' dans le PATH.
    """
    if john_path:
        if shutil.which(john_path) is None:
            raise JohnNotFoundError(
                f"Le binaire John the Ripper indiqué est introuvable ou non exécutable : {john_path}"
            )
        return john_path

    found = shutil.which("john")
    if found is None:
        raise JohnNotFoundError(
            "John the Ripper ('john') est introuvable dans le PATH. "
            "Installez-le (ex : apt install john / brew install john-jumbo) "
            "ou indiquez son chemin avec --john-path."
        )
    return found


def resolve_wordlist(wordlist: Optional[str]) -> str:
    """Résout le chemin de la wordlist à utiliser, ou lève WordlistError."""
    import os

    if wordlist:
        if not os.path.isfile(wordlist):
            raise WordlistError(f"Wordlist introuvable : {wordlist}")
        return wordlist

    for candidate in DEFAULT_ROCKYOU_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate

    raise WordlistError(
        "Aucune wordlist fournie et rockyou.txt introuvable aux emplacements "
        "par défaut. Précisez-la avec --wordlist /chemin/vers/liste.txt"
    )


def run_john_crack(
    hash_file: str,
    wordlist: str,
    john_path: str,
    extra_args: Optional[List[str]] = None,
) -> subprocess.CompletedProcess:
    """Lance John sur le fichier de hashs avec la wordlist fournie."""
    cmd = [
        john_path,
        f"--format={JOHN_FORMAT_LABEL}",
        f"--wordlist={wordlist}",
        hash_file,
    ]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=JOHN_TIMEOUT_SECONDS,
        check=False,
    )


def run_john_show(hash_file: str, john_path: str) -> subprocess.CompletedProcess:
    """Affiche les mots de passe déjà cassés pour ce fichier de hashs."""
    cmd = [john_path, f"--format={JOHN_FORMAT_LABEL}", "--show", hash_file]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=JOHN_TIMEOUT_SECONDS,
        check=False,
    )
