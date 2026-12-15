"""Tests de bout en bout de la CLI (src/cli.py), avec John the Ripper mocké."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import cli
from tests.pcap_builder import write_sample_pcap


def test_cli_dry_run_writes_hash_file_and_prints_password(tmp_path, capsys):
    pcap_path = tmp_path / "sample.pcap"
    write_sample_pcap(str(pcap_path))
    out_path = tmp_path / "hashes.txt"

    rc = cli.run([str(pcap_path), "--output", str(out_path), "--dry-run"])

    assert rc == 0
    captured = capsys.readouterr()
    assert "pass1234" in captured.out  # mot de passe simple affiché en clair
    assert "Mode --dry-run" in captured.out
    assert out_path.exists()
    content = out_path.read_text(encoding="utf-8")
    assert content.startswith("$netmd5$")


def test_cli_missing_capture_file_returns_error(tmp_path, capsys):
    rc = cli.run([str(tmp_path / "missing.pcap")])
    assert rc == 1
    captured = capsys.readouterr()
    assert "Erreur" in captured.err


def test_cli_runs_john_when_mocked(tmp_path, capsys, monkeypatch):
    pcap_path = tmp_path / "sample.pcap"
    write_sample_pcap(str(pcap_path))
    out_path = tmp_path / "hashes.txt"
    wordlist_path = tmp_path / "wordlist.txt"
    wordlist_path.write_text("test1234\n")

    monkeypatch.setattr(cli, "find_john", lambda john_path=None: "/usr/bin/john")

    def fake_crack(hash_file, wordlist, john_path, extra_args=None):
        return subprocess.CompletedProcess(
            args=["john"], returncode=0, stdout="1 password hash cracked\n", stderr=""
        )

    def fake_show(hash_file, john_path):
        return subprocess.CompletedProcess(
            args=["john", "--show"],
            returncode=0,
            stdout="2.2.2.2:test1234\n\n1 password hash cracked\n",
            stderr="",
        )

    monkeypatch.setattr(cli, "run_john_crack", fake_crack)
    monkeypatch.setattr(cli, "run_john_show", fake_show)

    rc = cli.run(
        [str(pcap_path), "--output", str(out_path), "--wordlist", str(wordlist_path)]
    )

    assert rc == 0
    captured = capsys.readouterr()
    assert "test1234" in captured.out


def test_cli_no_ospf_packets_found(tmp_path, capsys):
    from scapy.all import Ether, IP, UDP, wrpcap

    pcap_path = tmp_path / "noospf.pcap"
    wrpcap(str(pcap_path), [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP()])

    rc = cli.run([str(pcap_path)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "Aucun paquet OSPF" in captured.err


def test_cli_john_not_found_without_dry_run(tmp_path, capsys, monkeypatch):
    pcap_path = tmp_path / "sample.pcap"
    write_sample_pcap(str(pcap_path))
    out_path = tmp_path / "hashes.txt"

    from src.errors import JohnNotFoundError

    def raise_not_found(john_path=None):
        raise JohnNotFoundError("john introuvable")

    monkeypatch.setattr(cli, "find_john", raise_not_found)

    rc = cli.run([str(pcap_path), "--output", str(out_path)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "john introuvable" in captured.err
