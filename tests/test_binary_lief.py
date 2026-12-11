"""Tests for native binary LIEF scanner (symbols + stripped OID & byte constants)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.binary_lief import BinaryLIEFScanner


@pytest.mark.skipif(shutil.which("cc") is None, reason="C compiler not available")
def test_compiled_macho_and_stripped_binary(tmp_path: Path) -> None:
    c_src = tmp_path / "crypto_stub.c"
    c_src.write_text(
        """
#include <stdint.h>
#include <stdio.h>

// AES forward S-box prefix (16 bytes)
const uint8_t AES_SBOX[16] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
};

// DER-encoded OID for id-Ed25519 (1.3.101.112)
const uint8_t ED25519_OID[5] = { 0x06, 0x03, 0x2b, 0x65, 0x70 };

// ChaCha20 sigma constant
const char CHACHA_SIGMA[] = "expand 32-byte k";

int main(int argc, char **argv) {
    printf("%02x %02x %s\\n", AES_SBOX[argc % 16], ED25519_OID[argc % 5], CHACHA_SIGMA);
    return 0;
}
""",
        encoding="utf-8",
    )

    bin_path = tmp_path / "crypto_stub"
    subprocess.run(["cc", "-O2", str(c_src), "-o", str(bin_path)], check=True)
    if shutil.which("strip"):
        subprocess.run(["strip", str(bin_path)], check=True)

    rules = load_rules()
    catalog = AlgorithmCatalog(rules.algorithms)
    scanner = BinaryLIEFScanner(rules)

    assert scanner.supports_file(bin_path)
    findings = scanner.scan_file(bin_path)
    detected = {catalog.normalize_id(f) for f in findings}

    assert "AES" in detected
    assert "ED25519" in detected
    assert "CHACHA20" in detected
