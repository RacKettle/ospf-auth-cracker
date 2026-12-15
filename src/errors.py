"""Exceptions dédiées à l'outil ospf-auth-cracker.

Garder des types d'erreurs explicites permet à la CLI d'afficher des
messages clairs et de choisir un code de sortie pertinent, plutôt que de
laisser remonter des exceptions génériques.
"""


class OspfCrackerError(Exception):
    """Classe de base pour toutes les erreurs connues de l'outil."""


class CaptureFileError(OspfCrackerError):
    """Le fichier de capture est introuvable, illisible ou invalide."""


class ScapyNotInstalledError(OspfCrackerError):
    """Le paquet Python 'scapy' n'est pas installé."""


class NoOspfPacketFoundError(OspfCrackerError):
    """Aucun paquet OSPF (IP protocole 89) n'a été trouvé dans la capture."""


class OspfParsingError(OspfCrackerError):
    """Un paquet OSPF est trop court ou malformé pour être analysé."""


class JohnNotFoundError(OspfCrackerError):
    """Le binaire John the Ripper est introuvable dans le PATH."""


class WordlistError(OspfCrackerError):
    """Aucune wordlist valide n'a été fournie ou trouvée."""
