"""Tests for Tree-sitter AST source scanner and intra-procedural constant resolution."""

from __future__ import annotations

from pathlib import Path

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.orchestrator import ScanOrchestrator
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.source_ast import SourceASTScanner


def _scan(code: str, lang: str, filename: str) -> list[str]:
    rules = load_rules()
    catalog = AlgorithmCatalog(rules.algorithms)
    scanner = SourceASTScanner(rules)
    findings = scanner.scan_bytes(code.encode("utf-8"), lang=lang, location=filename)
    return [catalog.normalize_id(f) for f in findings]


def test_python_ast_and_constant_propagation() -> None:
    code = """
import hashlib as hl
from cryptography.hazmat.primitives.asymmetric import rsa

def legacy():
    alg = "md5"
    h = hl.new(alg)
    bits = 1024
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return h, key
"""
    ids = _scan(code, "python", "app.py")
    assert "MD5" in ids
    assert "RSA-1024" in ids


def test_python_pqc_and_aead() -> None:
    code = """
import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def seal():
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    cipher = AESGCM(b"0" * 32)
    return kem, cipher
"""
    ids = _scan(code, "python", "pqc.py")
    assert "ML-KEM-768" in ids
    assert "AES-256-GCM" in ids


def test_javascript_and_typescript_ast() -> None:
    js_code = """
const crypto = require("crypto");
function run() {
    const alg = "aes-256-gcm";
    crypto.createCipheriv(alg, key, iv);
    crypto.createHash("sha1");
    crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    return Math.random();
}
"""
    ids = _scan(js_code, "javascript", "index.js")
    assert "AES-256-GCM" in ids
    assert "SHA-1" in ids
    assert "RSA-2048" in ids
    assert "PRNG-NON-CRYPTO" in ids

    ts_code = """
async function digest(buf: Uint8Array) {
    return crypto.subtle.digest({ name: "SHA-256" }, buf);
}
"""
    ts_ids = _scan(ts_code, "typescript", "hash.ts")
    assert "SHA-256" in ts_ids


def test_go_ast_and_constant_propagation() -> None:
    go_code = """
package main

import (
    "crypto/md5"
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
)

func main() {
    _ = md5.New()
    _ = sha256.Sum256([]byte("hello"))
    bits := 4096
    _, _ = rsa.GenerateKey(rand.Reader, bits)
}
"""
    ids = _scan(go_code, "go", "main.go")
    assert "MD5" in ids
    assert "SHA-256" in ids
    assert "RSA-4096" in ids


def test_rust_ast_and_constant_propagation() -> None:
    rust_code = """
fn encrypt() {
    let bits = 2048;
    let _c = Aes256Gcm::new(&key);
    let _h = Sha256::digest(b"hello");
    let _k = RsaPrivateKey::new(&mut rng, bits);
    let _pq = MlKem768::generate(&mut rng);
}
"""
    ids = _scan(rust_code, "rust", "lib.rs")
    assert "AES-256-GCM" in ids
    assert "SHA-256" in ids
    assert "RSA-2048" in ids
    assert "ML-KEM-768" in ids


def test_parallel_directory_scan_thread_safety(tmp_path: Path) -> None:
    for idx in range(16):
        (tmp_path / f"mod_{idx}.py").write_text(
            "import hashlib\nhashlib.sha256(b'hello')\n", encoding="utf-8"
        )

    orchestrator = ScanOrchestrator(max_workers=4)
    result = orchestrator.scan(str(tmp_path))
    assert not result.errors
    by_id = {a.canonical_id: a for a in result.assets}
    assert "SHA-256" in by_id
    assert len(by_id["SHA-256"].occurrences) == 16
