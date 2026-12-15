# ospf-auth-cracker

Extracts OSPF authentication hashes (RFC 2328) from a network capture
(`.pcap` / `.pcapng`) and feeds them to [John the Ripper](https://www.openwall.com/john/)
for dictionary-based cracking.

## ⚠️ Authorized use only

This tool is intended exclusively for:
- your own test lab (e.g. GNS3, EVE-NG, home lab);
- a CTF;
- a penetration test for which you hold explicit written authorization
  covering the capture and cracking of network authentication.

Never use this tool against a capture or a network you are not authorized to
test. The author accepts no liability for misuse.

## What it does

For each OSPF packet (IP protocol 89) found in the capture, the tool inspects
the `AuType` field of the OSPF header:

| AuType | Meaning                       | Tool action |
|--------|-------------------------------|-------------|
| 0      | No authentication             | Skipped (reported) |
| 1      | Simple (cleartext) password   | Password printed directly, no cracking needed |
| 2      | Cryptographic MD5 authentication | Extracts the `key id`, digest length, sequence number and MD5 digest; generates a hash line in John's `net-md5` format |

The MD5 digest (type 2) is not included in the OSPF header's `packet length`
field: it is transmitted right after the OSPF packet itself, as a trailer
(RFC 2328, appendix D.4.3). The tool reads it from that location.

### Generated hash format

John the Ripper **`net-md5`** format (label `net-md5`, see
`net_md5_fmt_plug.c` in John the Ripper's bleeding-jumbo repository):

```
$netmd5$<salt_hex>$<digest_hex>
```

- `salt_hex`: the OSPF packet bytes (header + body, `packet length` bytes) as
  transmitted on the wire, hex-encoded.
- `digest_hex`: the MD5 digest (16 bytes) located right after the packet,
  hex-encoded.

The algorithm verified by John is `MD5(salt || password)`, where the password
is truncated or zero-padded to 16 bytes.

## Installation

```bash
git clone https://github.com/RacKettle/ospf-auth-cracker.git
cd ospf-auth-cracker
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

John the Ripper (preferably the "jumbo" build, which includes the `net-md5`
format) must be installed separately and available on your `PATH`, except in
`--dry-run` mode:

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
| `capture`      | (positional) `.pcap` / `.pcapng` / `.cap` file to analyze |
| `--wordlist`   | Path to the wordlist (default: `rockyou.txt` if found in a standard location, otherwise an error) |
| `--output`     | Output file for the `net-md5` hashes (default: `ospf_hashes.txt`) |
| `--john-path`  | Path to the `john` binary (default: looked up on `PATH`) |
| `--dry-run`    | Prepare the hash file without launching John the Ripper |

### Examples

Prepare the hash file only, without running John:

```bash
python3 -m src capture_ospf.pcapng 
```

```bash
python3 -m src capture_ospf.pcapng --output hashes.txt --dry-run
```

Extract and crack directly with a custom wordlist:

```bash
python3 -m src capture_ospf.pcapng --wordlist /path/to/wordlist.txt --output hashes.txt
```

With a non-standard John the Ripper binary:

```bash
python3 -m src capture_ospf.pcapng --john-path /opt/john/run/john
```

### Sample output

```
2 OSPF packet(s) found.

[Type 1 - simple password] 1 packet(s):
  router 1.1.1.1 (area 0.0.0.0) -> cleartext password: 'pass1234'

[Type 2 - MD5 authentication] 1 packet(s):
  router 2.2.2.2 (area 0.0.0.0) -> key_id=1, digest_len=16, seq=305419896

1 net-md5 hash line(s) written to ospf_hashes.txt

Running John the Ripper (wordlist=/usr/share/wordlists/rockyou.txt)...
...
Results (john --show):
2.2.2.2:test1234

1 password hash cracked, 0 left
```

## Known limitations

- The MD5 digest (RFC 2328, AuType=2) is the classic "Keyed MD5" algorithm.
  The newer cryptographic authentication of RFC 5709
  (HMAC-SHA1/256/384/512, John's `ospf` format) is **not** handled by this
  tool — only AuType 1 and 2 (RFC 2328) are covered.
- The OSPF checksum is not verified: a corrupted but consistently sized packet
  could produce an invalid hash.
- The default `rockyou.txt` wordlist is only looked up in a few standard
  locations (e.g. `/usr/share/wordlists/rockyou.txt` on Kali). On other
  systems, use `--wordlist`.
- The tool does not handle IPv6 beyond next-protocol detection
  (`Next Header` = 89); unusual IPv6 extension headers may not be processed by
  scapy as expected.
- Cracking relies solely on a wordlist (dictionary attack); no mutation rules
  or incremental brute-force attack are applied automatically (you can add
  your own John options by editing `src/john_runner.py` if needed).

## Project structure

```
ospf-auth-cracker/
├── requirements.txt
├── README.md
├── src/
│   ├── __init__.py
│   ├── __main__.py       # entry point `python3 -m src`
│   ├── cli.py            # argparse + orchestration
│   ├── errors.py         # dedicated exceptions
│   ├── pcap_reader.py    # pcap/pcapng reading via scapy, proto 89 filtering
│   ├── ospf_parser.py    # OSPF header parsing and auth extraction
│   ├── hash_writer.py    # net-md5 John hash line generation
│   └── john_runner.py    # john execution via subprocess (arg list)
└── tests/
    ├── conftest.py
    ├── pcap_builder.py    # builds test OSPF packets/pcaps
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

The tests generate demo pcaps with scapy (no external capture required) and
mock John the Ripper: they pass even if `john` is not installed on the machine.
