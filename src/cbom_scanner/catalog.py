"""Algorithm normalization, PQC enrichment, and risk classification catalog."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from cbom_scanner.models import (
    AssetType,
    CertificateMetadata,
    Primitive,
    RawFinding,
    RiskLevel,
)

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
    "SHAKE128": "SHAKE128",
    "SHAKE-128": "SHAKE128",
    "SHAKE256": "SHAKE256",
    "SHAKE-256": "SHAKE256",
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
    "AES-CTR": "AES-256-CTR",
    "AES-CFB": "AES-256-CFB",
    "AES-OFB": "AES-256-OFB",
    "AES-128-ECB": "AES-128-ECB",
    "AES-192-ECB": "AES-192-ECB",
    "AES-256-ECB": "AES-256-ECB",
    "AES-128-CBC": "AES-128-CBC",
    "AES-192-CBC": "AES-192-CBC",
    "AES-256-CBC": "AES-256-CBC",
    "AES-128-GCM": "AES-128-GCM",
    "AES-192-GCM": "AES-192-GCM",
    "AES-256-GCM": "AES-256-GCM",
    "AES-128-CTR": "AES-128-CTR",
    "AES-192-CTR": "AES-192-CTR",
    "AES-256-CTR": "AES-256-CTR",
    "AES-128-CFB": "AES-128-CFB",
    "AES-256-CFB": "AES-256-CFB",
    "AES-128-OFB": "AES-128-OFB",
    "AES-256-OFB": "AES-256-OFB",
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
    "ED448": "ED448",
    "X25519": "X25519",
    "X448": "X448",
    "HMAC": "HMAC",
    "HMAC-MD5": "HMAC-MD5",
    "HMAC-SHA1": "HMAC-SHA1",
    "HMAC-SHA-1": "HMAC-SHA1",
    "HMAC-SHA256": "HMAC-SHA256",
    "HMAC-SHA-256": "HMAC-SHA256",
    "HMAC-SHA384": "HMAC-SHA384",
    "HMAC-SHA-384": "HMAC-SHA384",
    "HMAC-SHA512": "HMAC-SHA512",
    "HMAC-SHA-512": "HMAC-SHA512",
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
    "SSLV2": "SSL-2.0",
    "SSL2": "SSL-2.0",
    "SSL-2": "SSL-2.0",
    "SSL-2.0": "SSL-2.0",
    "SSLV3": "SSL-3.0",
    "SSL3": "SSL-3.0",
    "SSL-3": "SSL-3.0",
    "SSL-3.0": "SSL-3.0",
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

        # Combine RSA + explicit key size (e.g., RSA + 1536 -> RSA-1536, RSA + 2048 -> RSA-2048)
        if cleaned == "RSA" and finding.key_size:
            return f"RSA-{finding.key_size}"

        # Resolve curve-parameterized EC keys (e.g., WebCrypto EC + namedCurve=P-384)
        if cleaned in ("EC", "ECDSA", "ECDSA-P256") and finding.curve:
            curve_key = re.sub(r"[\s_]+", "-", finding.curve.strip()).upper()
            if curve_key in self._alias_map:
                return self._alias_map[curve_key]

        # Handle WebCrypto / mode-prefixed AES with explicit key size (e.g. AES-GCM + 128)
        if cleaned in ("AES-GCM", "AES-CBC", "AES-ECB", "AES-CTR", "AES-CFB", "AES-OFB"):
            mode_part = cleaned.split("-", 1)[1]
            if finding.key_size:
                candidate = f"AES-{finding.key_size}-{mode_part}"
                if candidate in self._entries:
                    return candidate

        # Combine AES + explicit mode (only when mode is actually known; never guess GCM)
        if cleaned == "AES" and finding.mode:
            mode_part = finding.mode.strip().upper()
            if finding.key_size:
                candidate = f"AES-{finding.key_size}-{mode_part}"
                if candidate in self._entries:
                    return candidate
            default_size = "128" if mode_part == "ECB" else "256"
            candidate = f"AES-{default_size}-{mode_part}"
            if candidate in self._entries:
                return candidate
            if f"AES-{mode_part}" in self._alias_map:
                return self._alias_map[f"AES-{mode_part}"]

        # Check explicit key-size variant before generic alias defaults
        if finding.key_size and f"{cleaned}-{finding.key_size}" in self._entries:
            return f"{cleaned}-{finding.key_size}"

        if cleaned in self._alias_map:
            return self._alias_map[cleaned]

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
            c_bits = 80 if is_broken else (152 if bits >= 4096 else (128 if bits >= 3072 else 112))
            return {
                "name": canonical_id,
                "primitive": Primitive.PKE.value,
                "parameter_set": str(bits),
                "oid": "1.2.840.113549.1.1.1",
                "crypto_functions": ["keygen", "encrypt", "decrypt", "sign", "verify"],
                "classical_security_level": c_bits,
                "nist_quantum_security_level": 0,
                "risk_level": risk_val,
                "risk_tags": tags,
                "recommendation": "Migrate RSA to ML-KEM / ML-DSA or ensure >=2048 bits.",
            }

        return {}

    def certificate_classical_bits(
        self, cert: CertificateMetadata, risk_level: RiskLevel
    ) -> int | None:
        """Compute classical security bits for an X.509 certificate."""
        sig_norm = (cert.signature_algorithm or "").lower().replace("-", "")
        if any(weak_hash in sig_norm for weak_hash in ("md2", "md4", "md5", "sha1")):
            return 0

        pub_alg = (cert.public_key_algorithm or "").lower()
        bits = cert.key_size
        if bits is None:
            return None

        if "rsa" in pub_alg:
            if bits < 2048:
                return 80
            if bits >= 4096:
                return 152
            if bits >= 3072:
                return 128
            return 112
        if "ec" in pub_alg or "ed25519" in pub_alg or "ed448" in pub_alg:
            if "ed25519" in pub_alg:
                return 128
            if "ed448" in pub_alg:
                return 224
            return min(256, bits // 2)
        if "dsa" in pub_alg:
            return 80 if bits < 2048 else 112
        return 0 if risk_level == RiskLevel.BROKEN else None

    def classify_certificate(self, finding: RawFinding) -> tuple[RiskLevel, list[str], str | None]:
        """Determine risk level and tags for an X.509 certificate."""
        cert = finding.certificate_metadata
        if cert is None:
            return RiskLevel.UNKNOWN, [], None

        tags: list[str] = ["x509"]
        sig_norm = (cert.signature_algorithm or "").lower().replace("-", "")
        pub_alg = (cert.public_key_algorithm or "").lower()
        key_size = cert.key_size

        if cert.subject_name and cert.issuer_name and cert.subject_name == cert.issuer_name:
            tags.append("self-signed")

        now = datetime.now(UTC)
        is_expired = False
        is_not_yet_valid = False
        if cert.not_valid_after:
            try:
                if datetime.fromisoformat(cert.not_valid_after) < now:
                    is_expired = True
                    tags.append("expired")
            except ValueError:
                pass
        if cert.not_valid_before:
            try:
                if datetime.fromisoformat(cert.not_valid_before) > now:
                    is_not_yet_valid = True
                    tags.append("not-yet-valid")
            except ValueError:
                pass

        if any(weak_hash in sig_norm for weak_hash in ("md2", "md4", "md5", "sha1")):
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

        if "dsa" in pub_alg and key_size is not None and key_size < 2048:
            tags.extend(["broken", "insufficient-key-size"])
            return (
                RiskLevel.BROKEN,
                tags,
                "Replace DSA key < 2048 bits with Ed25519 or ML-DSA.",
            )

        if "ec" in pub_alg and key_size is not None and key_size < 224:
            tags.extend(["broken", "weak-curve"])
            return (
                RiskLevel.BROKEN,
                tags,
                "Replace weak EC curve (< 224 bits) with P-256/P-384 or ML-DSA.",
            )

        if is_expired or is_not_yet_valid:
            tags.append("quantum-vulnerable")
            return (
                RiskLevel.WEAK,
                tags,
                "Renew/replace expired or invalid certificate and plan PQC migration.",
            )

        if any(
            k in pub_alg for k in ("rsa", "ec", "dsa", "ed25519", "ed448", "x25519", "x448", "dh")
        ):
            tags.append("quantum-vulnerable")
            return (
                RiskLevel.QUANTUM_VULNERABLE,
                tags,
                "Plan certificate migration to ML-DSA or hybrid PQC certificates.",
            )

        return RiskLevel.UNKNOWN, tags, None
