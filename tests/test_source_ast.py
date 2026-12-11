"""Tests for Tree-sitter AST source scanner and intra-procedural constant resolution."""

from __future__ import annotations

from pathlib import Path

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import RawFinding
from cbom_scanner.orchestrator import ScanOrchestrator
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.source_ast import SourceASTScanner


def _scan_raw(code: str, lang: str, filename: str) -> list[RawFinding]:
    rules = load_rules()
    scanner = SourceASTScanner(rules)
    return scanner.scan_bytes(code.encode("utf-8"), lang=lang, location=filename)


def _scan(code: str, lang: str, filename: str) -> list[str]:
    rules = load_rules()
    catalog = AlgorithmCatalog(rules.algorithms)
    return [catalog.normalize_id(f) for f in _scan_raw(code, lang, filename)]


def test_python_ast_control_flow_aliases_and_modes() -> None:
    code = """
import hashlib as hl
from hashlib import sha512, md5 as my_md5
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
import inspect

def legacy(cond):
    if cond:
        alg = "md5"
    else:
        alg = "sha256"
    h = hl.new(alg)
    _ = my_md5(b"x")
    _ = sha512(b"y")
    _ = hl.new(name="sha256")
    bits = 1024
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    _ = RSA.generate(1024)
    _ = ec.generate_private_key(ec.SECP384R1())
    _ = Cipher(
        algorithms.AES(b"0" * 32),
        modes.GCM(b"0" * 12),
    )
    _ = AES.new(
        b"0" * 16,
        AES.MODE_CBC,
    )
    _ = inspect.Signature()
    return h, key
"""
    ids = _scan(code, "python", "app.py")
    assert "MD5" in ids
    assert "SHA-256" in ids
    assert "SHA-512" in ids
    assert "RSA-1024" in ids
    assert "ECDSA-P384" in ids
    assert "AES-256-GCM" in ids
    assert "AES-256-CBC" in ids
    assert "ML-DSA-65" not in ids  # inspect.Signature() must not false-positive


def test_python_pqc_dynamic_args_and_scope_isolation() -> None:
    code = """
import oqs
from oqs import Signature
import hashlib

def func_a():
    alg = "md5"
    kem = oqs.KeyEncapsulation("ML-KEM-512")
    sig = Signature("ML-DSA-44")
    return kem, sig, alg

def func_b():
    return hashlib.new(alg)
"""
    ids = _scan(code, "python", "pqc.py")
    assert "ML-KEM-512" in ids
    assert "ML-DSA-44" in ids
    assert "MD5" not in ids  # func_a's `alg` must not leak into func_b


def test_javascript_and_typescript_ast() -> None:
    js_code = """
import { createHash as ch } from "node:crypto";
const crypto = require("crypto");
function run() {
    const alg = `sha512`;
    ch("md5");
    crypto.createCipheriv("aes-256-gcm", key, iv);
    crypto.createHash(alg);
    const bits = 1024;
    crypto.generateKeyPairSync("rsa", { modulusLength: bits });
    crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });
    return Math.random();
}
"""
    ids = _scan(js_code, "javascript", "index.mjs")
    assert "MD5" in ids
    assert "SHA-512" in ids
    assert "AES-256-GCM" in ids
    assert "RSA-1024" in ids
    assert "ECDSA-P384" in ids
    assert "PRNG-NON-CRYPTO" in ids

    ts_code = """
async function digest(buf: Uint8Array) {
    const alg = "sha1" as const;
    await crypto.subtle.digest(alg, buf);
    return crypto.subtle.encrypt({ name: "AES-GCM", length: 128 }, key, buf);
}
"""
    ts_ids = _scan(ts_code, "typescript", "hash.ts")
    assert "SHA-1" in ts_ids
    assert "AES-128-GCM" in ts_ids


def test_go_ast_aliases_and_math_vs_crypto_rand() -> None:
    go_code = """
package main

import (
    mymd5 "crypto/md5"
    crand "crypto/rand"
    mrand "math/rand"
    "crypto/rsa"
    "crypto/sha256"
    "crypto/sha512"
    "github.com/cloudflare/circl/kem/mlkem/mlkem1024"
)

func main() {
    _ = mymd5.New()
    _ = sha256.New224()
    _ = sha512.New384()
    buf := make([]byte, 16)
    _, _ = crand.Read(buf)
    _, _ = mrand.Read(buf)
    bits := 4096
    _, _ = rsa.GenerateKey(crand.Reader, bits)
    _, _, _ = mlkem1024.GenerateKeyPair(crand.Reader)
}
"""
    ids = _scan(go_code, "go", "main.go")
    assert "MD5" in ids
    assert "SHA-224" in ids
    assert "SHA-384" in ids
    assert "CSPRNG" in ids
    assert "PRNG-NON-CRYPTO" in ids
    assert "RSA-4096" in ids
    assert "ML-KEM-1024" in ids


def test_rust_ast_and_ring_constants() -> None:
    rust_code = """
use sha2::Sha256 as MySha;

fn encrypt() {
    let bits = 2048;
    let _c = Aes128Gcm::new(&key);
    let _h = MySha::digest(b"hello");
    let _k = RsaPrivateKey::new(&mut rng, bits);
    let _pq = MlKem1024::generate(&mut rng);
    let _u = UnboundKey::new(&aead::AES_256_GCM, &raw);
}
"""
    ids = _scan(rust_code, "rust", "lib.rs")
    assert "AES-128-GCM" in ids
    assert "AES-256-GCM" in ids
    assert "SHA-256" in ids
    assert "RSA-2048" in ids
    assert "ML-KEM-1024" in ids


def test_source_scanner_negative_and_size_guards(tmp_path: Path) -> None:
    rules = load_rules()
    scanner = SourceASTScanner(rules, max_file_bytes=64)
    assert scanner.scan_bytes(b"puts 'hi'", lang="ruby", location="a.rb") == []
    assert scanner.scan_file(tmp_path / "does_not_exist.py") == []

    big_py = tmp_path / "big.py"
    big_py.write_text("import hashlib\nhashlib.md5(b'x')\n" + ("# pad\n" * 20), encoding="utf-8")
    assert scanner.scan_file(big_py) == []

    bin_py = tmp_path / "null.py"
    bin_py.write_bytes(b"\x00\x01hashlib.md5(b'x')")
    assert scanner.scan_file(bin_py) == []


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
