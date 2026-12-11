"""X.509 certificate and TLS configuration scanner."""

from __future__ import annotations

import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from cbom_scanner.models import (
    AssetType,
    CertificateMetadata,
    Confidence,
    Occurrence,
    RawFinding,
    SourceKind,
)
from cbom_scanner.scanners.base import ScanContext

_CERT_EXTS: frozenset[str] = frozenset({".pem", ".crt", ".cer", ".der"})
_TLS_CONFIG_EXTS: frozenset[str] = frozenset({".conf", ".cnf", ".cfg", ".yaml", ".yml"})

_PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
    re.DOTALL,
)

_TLS_PROTO_RE = re.compile(
    r"\b(TLSv1(?:\.[0-3])?|SSLv[23]|TLS1\.[0-3])\b",
    re.IGNORECASE,
)

_CIPHER_DIRECTIVE_RE = re.compile(
    r"(?:ssl_ciphers|SSLCipherSuite|CipherString|ciphers)\s*[=:\s]\s*([^\n;#]+)",
    re.IGNORECASE,
)


def _extract_pub_key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC ({pub.curve.name})", pub.curve.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 255
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    return type(pub).__name__, None


def _cert_to_metadata(cert: x509.Certificate) -> CertificateMetadata:
    pub_alg, key_size = _extract_pub_key_info(cert)
    sig_alg = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
    if sig_alg == "Unknown OID" and cert.signature_hash_algorithm:
        sig_alg = cert.signature_hash_algorithm.name

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(name.value) for name in san_ext.value]
    except x509.ExtensionNotFound:
        pass

    return CertificateMetadata(
        subject_name=cert.subject.rfc4514_string(),
        issuer_name=cert.issuer.rfc4514_string(),
        not_valid_before=cert.not_valid_before_utc.isoformat(),
        not_valid_after=cert.not_valid_after_utc.isoformat(),
        signature_algorithm=sig_alg,
        public_key_algorithm=pub_alg,
        key_size=key_size,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
        subject_alternative_names=sans,
    )


class CertsTLSScanner:
    """Parses X.509 certificates (PEM/DER) and TLS server configuration directives."""

    def supports_file(self, path: Path) -> bool:
        """Return True if path is a certificate or candidate TLS configuration file."""
        ext = path.suffix.lower()
        return ext in _CERT_EXTS or ext in _TLS_CONFIG_EXTS

    def scan_file(self, path: Path, context: ScanContext | None = None) -> list[RawFinding]:
        """Scan a certificate or TLS config file for cryptographic assets."""
        ext = path.suffix.lower()
        loc = context.format_location(path) if context else path.as_posix()
        layer_digest = context.layer_digest if context else None

        if ext in _CERT_EXTS:
            return self._scan_cert_file(path, loc, layer_digest)
        if ext in _TLS_CONFIG_EXTS:
            return self._scan_tls_config(path, loc, layer_digest)
        return []

    def _scan_cert_file(self, path: Path, loc: str, layer_digest: str | None) -> list[RawFinding]:
        try:
            raw = path.read_bytes()
        except OSError:
            return []

        certs: list[x509.Certificate] = []
        pem_blocks = _PEM_BLOCK_RE.findall(raw)
        if pem_blocks:
            for block in pem_blocks:
                try:
                    certs.append(x509.load_pem_x509_certificate(block))
                except Exception:
                    continue
        elif path.suffix.lower() in (".der", ".crt", ".cer"):
            try:
                certs.append(x509.load_der_x509_certificate(raw))
            except Exception:
                return []

        findings: list[RawFinding] = []
        for cert in certs:
            meta = _cert_to_metadata(cert)
            findings.append(
                RawFinding(
                    algorithm_hint=meta.subject_name or "X509",
                    asset_type=AssetType.CERTIFICATE,
                    key_size=meta.key_size,
                    oid=cert.signature_algorithm_oid.dotted_string,
                    certificate_metadata=meta,
                    occurrence=Occurrence(
                        location=loc,
                        symbol=meta.subject_name,
                        layer_digest=layer_digest,
                        source_kind=SourceKind.CERTIFICATE,
                        confidence=Confidence.HIGH,
                        rule_id="x509-certificate",
                    ),
                )
            )
        return findings

    def _scan_tls_config(self, path: Path, loc: str, layer_digest: str | None) -> list[RawFinding]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        # Only parse files that actually mention TLS/SSL directives
        tls_markers = ("ssl_protocols", "ssl_ciphers", "minprotocol", "cipherstring", "tlsv1")
        if not any(kw in text.lower() for kw in tls_markers):
            return []

        findings: list[RawFinding] = []
        cipher_suites: list[str] = []
        for m in _CIPHER_DIRECTIVE_RE.finditer(text):
            raw_ciphers = m.group(1).strip().strip("\"'")
            for part in re.split(r"[:,\s]+", raw_ciphers):
                token = part.strip()
                if token and not token.startswith("!") and token.upper() != "HIGH":
                    cipher_suites.append(token)

        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for m in _TLS_PROTO_RE.finditer(stripped):
                proto_raw = m.group(1)
                findings.append(
                    RawFinding(
                        algorithm_hint=proto_raw,
                        asset_type=AssetType.PROTOCOL,
                        protocol_version=proto_raw.replace("TLSv", "").replace("TLS", ""),
                        cipher_suites=cipher_suites,
                        occurrence=Occurrence(
                            location=loc,
                            line=idx,
                            symbol=proto_raw,
                            layer_digest=layer_digest,
                            source_kind=SourceKind.TLS_CONFIG,
                            confidence=Confidence.HIGH,
                            snippet=stripped[:200],
                            rule_id="tls-config-protocol",
                        ),
                    )
                )
        return findings
