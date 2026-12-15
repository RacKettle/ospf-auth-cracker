# ospf-auth-cracker

Extrait les hashs d'authentification OSPF (RFC 2328) d'une capture réseau
(`.pcap` / `.pcapng`) et les soumet à [John the Ripper](https://www.openwall.com/john/)
pour cassage par dictionnaire.

## ⚠️ Usage légal uniquement

Cet outil est destiné exclusivement à :
- votre propre laboratoire de test (ex. GNS3, EVE-NG, lab maison) ;
- un CTF ;
- un pentest pour lequel vous disposez d'une autorisation écrite explicite
  couvrant la capture et le cassage d'authentifications réseau.

N'utilisez jamais cet outil sur une capture ou un réseau pour lesquels vous
n'avez pas d'autorisation. L'auteur décline toute responsabilité en cas de
mauvais usage.

## Ce que fait l'outil

Pour chaque paquet OSPF (IP protocole 89) trouvé dans la capture, l'outil
regarde le champ `AuType` de l'en-tête OSPF :

| AuType | Signification            | Action de l'outil |
|--------|---------------------------|--------------------|
| 0      | Aucune authentification   | Ignoré (signalé)   |
| 1      | Mot de passe simple (clair) | Mot de passe affiché directement, aucun cassage nécessaire |
| 2      | Authentification MD5 cryptographique | Extraction du `key id`, de la longueur du digest, du numéro de séquence et du digest MD5 ; génération d'une ligne de hash au format John `net-md5` |

Le digest MD5 (type 2) n'est pas inclus dans le champ `packet length` de
l'en-tête OSPF : il est transmis juste après le paquet OSPF lui-même, comme
un "trailer" (RFC 2328, annexe D.4.3). L'outil le récupère à cet
emplacement.

### Format de hash généré

Format John the Ripper **`net-md5`** (label `net-md5`, voir
`net_md5_fmt_plug.c` dans le dépôt bleeding-jumbo de John The Ripper) :

```
$netmd5$<salt_hex>$<digest_hex>
```

- `salt_hex` : octets du paquet OSPF (en-tête + corps, `packet length`
  octets) tels que transmis sur le câble, encodés en hexadécimal.
- `digest_hex` : le digest MD5 (16 octets) situé juste après le paquet,
  encodé en hexadécimal.

L'algorithme vérifié par John est `MD5(salt || mot_de_passe)`, le mot de
passe étant tronqué ou complété par des zéros à 16 octets.

## Installation

```bash
cd /Users/tristanmartinez/Claude/tools/ospf-auth-cracker
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

John the Ripper (de préférence la version "jumbo", qui inclut le format
`net-md5`) doit être installé séparément et disponible dans le `PATH`,
sauf en mode `--dry-run` :

```bash
# Debian/Ubuntu
sudo apt install john

# macOS (Homebrew)
brew install john-jumbo
```

## Usage

```bash
python3 -m src capture.pcapng [options]
```

### Options

| Option         | Description |
|----------------|-------------|
| `capture`      | (positionnel) Fichier `.pcap` / `.pcapng` / `.cap` à analyser |
| `--wordlist`   | Chemin vers la wordlist (défaut : `rockyou.txt` si trouvé dans un emplacement standard, sinon erreur) |
| `--output`     | Fichier de sortie pour les hashs `net-md5` (défaut : `ospf_hashes.txt`) |
| `--john-path`  | Chemin vers le binaire `john` (défaut : recherche dans le `PATH`) |
| `--dry-run`    | Prépare le fichier de hashs sans lancer John the Ripper |

### Exemples

Préparer uniquement le fichier de hashs, sans lancer John :

```bash
python3 -m src capture_ospf.pcapng --output hashes.txt --dry-run
```

Extraire et casser directement avec une wordlist personnalisée :

```bash
python3 -m src capture_ospf.pcapng --wordlist /chemin/vers/wordlist.txt --output hashes.txt
```

Avec un binaire John the Ripper non standard :

```bash
python3 -m src capture_ospf.pcapng --john-path /opt/john/run/john
```

### Exemple de sortie

```
2 paquet(s) OSPF trouvé(s).

[Type 1 - mot de passe simple] 1 paquet(s) :
  routeur 1.1.1.1 (area 0.0.0.0) -> mot de passe en clair : 'pass1234'

[Type 2 - authentification MD5] 1 paquet(s) :
  routeur 2.2.2.2 (area 0.0.0.0) -> key_id=1, digest_len=16, seq=305419896

1 ligne(s) de hash net-md5 écrite(s) dans ospf_hashes.txt

Lancement de John the Ripper (wordlist=/usr/share/wordlists/rockyou.txt)...
...
Résultats (john --show) :
2.2.2.2:test1234

1 password hash cracked, 0 left
```

## Limites connues

- Le digest MD5 (RFC 2328, AuType=2) est l'algorithme "Keyed MD5" classique.
  Les authentifications cryptographiques plus récentes de RFC 5709
  (HMAC-SHA1/256/384/512, format John `ospf`) ne sont **pas** gérées par cet
  outil — seul AuType 1 et 2 (RFC 2328) sont couverts.
- Le checksum OSPF n'est pas vérifié : un paquet corrompu mais de taille
  cohérente pourrait produire un hash invalide.
- La wordlist `rockyou.txt` par défaut n'est recherchée qu'à quelques
  emplacements standards (ex. `/usr/share/wordlists/rockyou.txt` sous
  Kali). Sur d'autres systèmes, utilisez `--wordlist`.
- L'outil ne gère pas IPv6 au-delà de la détection du protocole suivant
  (`Next Header` = 89) ; les en-têtes d'extension IPv6 inhabituels peuvent
  ne pas être traités par scapy comme attendu.
- Le cassage dépend uniquement d'une wordlist (attaque par dictionnaire) ;
  aucune règle de mutation ni attaque par force brute incrémentale n'est
  appliquée automatiquement (vous pouvez ajouter vos propres options John
  en modifiant `src/john_runner.py` si besoin).

## Structure du projet

```
ospf-auth-cracker/
├── requirements.txt
├── README.md
├── src/
│   ├── __init__.py
│   ├── __main__.py       # point d'entrée `python3 -m src`
│   ├── cli.py            # argparse + orchestration
│   ├── errors.py         # exceptions dédiées
│   ├── pcap_reader.py    # lecture pcap/pcapng via scapy, filtrage proto 89
│   ├── ospf_parser.py     # parsing de l'en-tête OSPF et extraction auth
│   ├── hash_writer.py     # génération des lignes de hash John net-md5
│   └── john_runner.py     # exécution de john via subprocess (liste d'args)
└── tests/
    ├── conftest.py
    ├── pcap_builder.py    # fabrique des paquets/pcaps OSPF de test
    ├── test_ospf_parser.py
    ├── test_hash_writer.py
    ├── test_pcap_reader.py
    └── test_cli.py
```

## Tests

```bash
pip install pytest
pytest tests/ -v
```

Les tests génèrent des pcaps de démonstration avec scapy (aucune capture
externe requise) et mockent John the Ripper : ils passent même si `john`
n'est pas installé sur la machine.
