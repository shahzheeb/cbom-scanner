"""Algorithm normalization, PQC enrichment, and risk classification catalog."""

from __future__ import annotations

import re
from typing import Any

from cbom_scanner.models import AssetType, Primitive, RawFinding, RiskLevel

_DYNAMIC_NORM_MAP: dict[str, str] = {
    "MD5": "MD5",
    "MD4": "MD4",
    "SHA1": "SHA-1",
    "SHA-1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA-224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA-256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA-384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA-512": "SHA-512",
    "SHA3-256": "SHA3-256",
    "SHA3_256": "SHA3-256",
    "SHA3-512": "SHA3-512",
    "SHA3_512": "SHA3-512",
    "BLAKE2B": "BLAKE2B",
    "BLAKE2S": "BLAKE2S",
    "BLAKE3": "BLAKE3",
    "DES": "DES",
    "DES-CBC": "DES",
    "DES-ECB": "DES",
    "3DES": "3DES",
    "DES3": "3DES",
    "DES-EDE3": "3DES",
    "DES-EDE3-CBC": "3DES",
    "TRIPLEDES": "3DES",
    "RC4": "RC4",
    "ARC4": "RC4",
    "ARCFOUR": "RC4",
    "RC2": "RC2",
    "BLOWFISH": "BLOWFISH",
    "BF-CBC": "BLOWFISH",
    "AES": "AES",
    "AES-GCM": "AES-256-GCM",
    "AES-CBC": "AES-256-CBC",
    "AES-ECB": "AES-128-ECB",
    "AES-128-ECB": "AES-128-ECB",
    "AES-256-ECB": "AES-256-ECB",
    "AES-128-CBC": "AES-128-CBC",
    "AES-256-CBC": "AES-256-CBC",
    "AES-128-GCM": "AES-128-GCM",
    "AES-192-GCM": "AES-192-GCM",
    "AES-256-GCM": "AES-256-GCM",
    "AES-256-CTR": "AES-256-CTR",
    "CHACHA20": "CHACHA20",
    "CHACHA20-POLY1305": "CHACHA20-POLY1305",
    "RSA": "RSA",
    "RSA-OAEP": "RSA",
    "RSA-PSS": "RSA",
    "DSA": "DSA",
    "EC": "ECDSA-P256",
    "ECDSA": "ECDSA-P256",
    "ECDH": "ECDH",
    "P-256": "ECDSA-P256",
    "SECP256R1": "ECDSA-P256",
    "PRIME256V1": "ECDSA-P256",
    "P-384": "ECDSA-P384",
    "SECP384R1": "ECDSA-P384",
    "P-521": "ECDSA-P521",
    "SECP521R1": "ECDSA-P521",
    "ED25519": "ED25519",
    "X25519": "X25519",
    "HMAC": "HMAC",
    "HMAC-SHA1": "HMAC-SHA1",
    "HMAC-SHA-1": "HMAC-SHA1",
    "HMAC-SHA256": "HMAC-SHA256",
    "HMAC-SHA-256": "HMAC-SHA256",
    "PBKDF2": "PBKDF2",
    "SCRYPT": "SCRYPT",
    "ARGON2": "ARGON2ID",
    "ARGON2ID": "ARGON2ID",
    "BCRYPT": "BCRYPT",
    "HKDF": "HKDF",
    "ML-KEM-512": "ML-KEM-512",
    "KYBER512": "ML-KEM-512",
    "KYBER-512": "ML-KEM-512",
    "ML-KEM-768": "ML-KEM-768",
    "KYBER768": "ML-KEM-768",
    "KYBER-768": "ML-KEM-768",
    "ML-KEM-1024": "ML-KEM-1024",
    "KYBER1024": "ML-KEM-1024",
    "KYBER-1024": "ML-KEM-1024",
    "ML-DSA-44": "ML-DSA-44",
    "DILITHIUM2": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "DILITHIUM3": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
    "DILITHIUM5": "ML-DSA-87",
    "SLH-DSA-SHA2-128S": "SLH-DSA-SHA2-128S",
    "SPHINCS+": "SLH-DSA-SHA2-128S",
    "TLSV1": "TLS-1.0",
    "TLSV1.0": "TLS-1.0",
    "TLS-1.0": "TLS-1.0",
    "TLS1.0": "TLS-1.0",
    "TLSV1.1": "TLS-1.1",
    "TLS-1.1": "TLS-1.1",
    "TLS1.1": "TLS-1.1",
    "TLSV1.2": "TLS-1.2",
    "TLS-1.2": "TLS-1.2",
    "TLS1.2": "TLS-1.2",
    "TLSV1.3": "TLS-1.3",
    "TLS-1.3": "TLS-1.3",
    "TLS1.3": "TLS-1.3",
}


class AlgorithmCatalog:
    """Normalizes raw hints and enriches cryptographic assets with PQC & risk metadata."""

    def __init__(self, entries: dict[str, dict[str, Any]]) -> None:
        self._entries = entries
        self._alias_map: dict[str, str] = dict(_DYNAMIC_NORM_MAP)
        for canon_id, meta in entries.items():
            self._alias_map[canon_id.upper()] = canon_id
            for alias in meta.get("aliases", []):
                self._alias_map[str(alias).upper()] = canon_id

    def normalize_id(self, finding: RawFinding) -> str:
        """Resolve a RawFinding to a canonical algorithm/protocol/cert ID."""
        if finding.asset_type == AssetType.CERTIFICATE and finding.certificate_metadata:
            fp = finding.certificate_metadata.fingerprint_sha256 or "unknown"
            return f"X509:{fp[:16]}"

        raw = finding.algorithm_hint.strip()
        cleaned = re.sub(r"[\s_]+", "-", raw).upper()

        # Combine RSA + explicit key size (e.g., RSA + 2048 -> RSA-2048)
        if cleaned == "RSA" and finding.key_size:
            candidate = f"RSA-{finding.key_size}"
            if candidate in self._entries:
                return candidate
            if finding.key_size < 2048:
                return "RSA-1024"
            return candidate

        # Combine AES + key_size + mode if available
        if cleaned == "AES" and (finding.key_size or finding.mode):
            size_part = str(finding.key_size or 256)
            mode_part = (finding.mode or "GCM").upper()
            candidate = f"AES-{size_part}-{mode_part}"
            if candidate in self._entries:
                return candidate

        if cleaned in self._alias_map:
            return self._alias_map[cleaned]

        # Handle WebCrypto / OpenSSL style names like "AES-GCM" or "RSA-2048"
        if finding.key_size and f"{cleaned}-{finding.key_size}" in self._entries:
            return f"{cleaned}-{finding.key_size}"

        return cleaned or "UNKNOWN"

    def lookup(self, canonical_id: str) -> dict[str, Any]:
        """Return catalog metadata for canonical_id or safe defaults."""
        if canonical_id in self._entries:
            return self._entries[canonical_id]

        # Fallback for parameterized RSA sizes not explicitly enumerated (e.g. RSA-1536)
        if canonical_id.startswith("RSA-"):
            try:
                bits = int(canonical_id.split("-", 1)[1])
            except ValueError:
                bits = 2048
            is_broken = bits < 2048
            risk_val = RiskLevel.BROKEN.value if is_broken else RiskLevel.QUANTUM_VULNERABLE.value
            tags = ["broken", "insufficient-key-size"] if is_broken else ["quantum-vulnerable"]
            return {
                "name": canonical_id,
                "primitive": Primitive.PKE.value,
                "parameter_set": str(bits),
                "oid": "1.2.840.113549.1.1.1",
                "crypto_functions": ["keygen", "encrypt", "decrypt", "sign", "verify"],
                "classical_security_level": 80 if is_broken else 112,
                "nist_quantum_security_level": 0,
                "risk_level": risk_val,
                "risk_tags": tags,
                "recommendation": "Migrate RSA to ML-KEM / ML-DSA or ensure >=2048 bits.",
            }

        return {}

    def classify_certificate(self, finding: RawFinding) -> tuple[RiskLevel, list[str], str | None]:
        """Determine risk level and tags for an X.509 certificate."""
        cert = finding.certificate_metadata
        if cert is None:
            return RiskLevel.UNKNOWN, [], None

        tags: list[str] = ["x509"]
        sig_alg = (cert.signature_algorithm or "").lower()
        pub_alg = (cert.public_key_algorithm or "").lower()
        key_size = cert.key_size

        if "md5" in sig_alg or "sha1" in sig_alg:
            tags.extend(["broken", "weak-cert-signature"])
            return (
                RiskLevel.BROKEN,
                tags,
                "Re-issue certificate using SHA-256/SHA-384 and strong or PQC signature.",
            )

        if "rsa" in pub_alg and key_size is not None and key_size < 2048:
            tags.extend(["broken", "insufficient-key-size"])
            return (
                RiskLevel.BROKEN,
                tags,
                "Replace RSA key < 2048 bits immediately.",
            )

        if any(k in pub_alg for k in ("rsa", "ec", "dsa", "ed25519", "ed448")):
            tags.append("quantum-vulnerable")
            return (
                RiskLevel.QUANTUM_VULNERABLE,
                tags,
                "Plan certificate migration to ML-DSA or hybrid PQC certificates.",
            )

        return RiskLevel.UNKNOWN, tags, None
