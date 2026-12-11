"""Tests for native binary LIEF scanner (symbols + stripped OID & byte constants)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import lief
import pytest

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import SourceKind
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.binary_lief import BinaryLIEFScanner


def test_signature_byte_constants_valid_hex() -> None:
    rules = load_rules()
    by_id = {c.id: c for c in rules.binary_signatures.byte_constants}
    for const in by_id.values():
        raw = bytes.fromhex(const.hex)
        assert len(raw) >= 16
    assert by_id["sha256-k-le"].hex == "982f8a4291443771cffbc0b5a5dbb5e9"
    assert by_id["sha256-k-be"].hex == "428a2f9871374491b5c0fbcfe9b5dba5"
    assert by_id["md5-t-le"].hex == "78a46ad756b7c7e8db702024eecebdc1"
    assert by_id["sha1-h-le"].hex == "0123456789abcdeffedcba9876543210"
    assert by_id["curve25519-p-le"].hex == (
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    )


@pytest.mark.skipif(shutil.which("cc") is None, reason="C compiler not available")
def test_compiled_macho_stripped_constants_and_symbols(tmp_path: Path) -> None:
    c_src = tmp_path / "crypto_stub.c"
    c_src.write_text(
        """
#include <stdint.h>
#include <stdio.h>

const uint8_t AES_SBOX[16] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
};

const uint8_t SHA256_K_LE[16] = {
    0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71,
    0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9
};

const uint8_t MD5_T_LE[16] = {
    0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8,
    0xdb, 0x70, 0x20, 0x24, 0xee, 0xce, 0xbd, 0xc1
};

const uint8_t ED25519_OID[5] = { 0x06, 0x03, 0x2b, 0x65, 0x70 };
const char CHACHA_SIGMA[] = "expand 32-byte k";
const char OPENSSL_C_PATH[] = "crypto/aes/aes_core.c";

void EVP_aes_256_gcm(void) {}

int main(int argc, char **argv) {
    EVP_aes_256_gcm();
    printf("%02x %02x %02x %02x %s %s\\n",
           AES_SBOX[argc % 16], SHA256_K_LE[argc % 16], MD5_T_LE[argc % 16],
           ED25519_OID[argc % 5], CHACHA_SIGMA, OPENSSL_C_PATH);
    return 0;
}
""",
        encoding="utf-8",
    )

    bin_path = tmp_path / "crypto_stub"
    subprocess.run(["cc", "-O2", str(c_src), "-o", str(bin_path)], check=True)

    rules = load_rules()
    catalog = AlgorithmCatalog(rules.algorithms)
    scanner = BinaryLIEFScanner(rules)

    # Unstripped: symbol detection fires
    unstripped = scanner.scan_file(bin_path)
    assert any(
        f.occurrence.source_kind == SourceKind.BINARY_SYMBOL
        and catalog.normalize_id(f) == "AES-256-GCM"
        for f in unstripped
    )

    if shutil.which("strip"):
        subprocess.run(["strip", str(bin_path)], check=True)

    assert scanner.supports_file(bin_path)
    findings = scanner.scan_file(bin_path)
    detected = {catalog.normalize_id(f) for f in findings}

    assert {"AES", "SHA-256", "MD5", "ED25519", "CHACHA20"}.issubset(detected)
    # Non-Go C binary path string "crypto/aes/aes_core.c" must NOT trigger bin-str-crypto/aes
    assert not any(f.occurrence.rule_id == "bin-str-crypto/aes" for f in findings)


def test_binary_lief_mocked_elf_and_negative_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules = load_rules()
    scanner = BinaryLIEFScanner(rules)

    tiny = tmp_path / "tiny.bin"
    tiny.write_bytes(b"\x7fELF" + b"\x00" * 10)
    assert not scanner.supports_file(tiny)
    assert scanner.scan_file(tiny) == []

    bad_elf = tmp_path / "bad.elf"
    bad_elf.write_bytes(b"\x7fELF" + b"\x00" * 100)
    assert scanner.supports_file(bad_elf)
    assert scanner.scan_file(bad_elf) == []

    class _FakeSection:
        def __init__(self, name: str, content: bytes) -> None:
            self.name = name
            self.content = list(content)
            self.offset = 0x100

    class _FakeELF:
        def __init__(self) -> None:
            self.libraries = ["libssl.so.3", "libcrypto.so.3"]
            self.imported_functions = ["EVP_sha256"]
            self.symbols: list[str] = []
            self.sections = [_FakeSection(".gopclntab", b"crypto/md5.Sum")]

    # Patch isinstance checks for _FakeELF via monkeypatch on lief.ELF.Binary / lief.Binary
    monkeypatch.setattr(lief, "parse", lambda _p: _FakeELF())
    monkeypatch.setattr(lief.ELF, "Binary", _FakeELF)
    monkeypatch.setattr(lief, "Binary", _FakeELF)

    findings = scanner.scan_file(bad_elf)
    hints = {f.algorithm_hint for f in findings}
    assert {"TLS-1.3", "TLS-1.2", "SHA-256", "MD5"}.issubset(hints)
