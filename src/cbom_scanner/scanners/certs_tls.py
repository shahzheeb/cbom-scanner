"""X.509 certificate and TLS configuration scanner."""

from __future__ import annotations

import re
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import SignatureAlgorithmOID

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
    rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----\s+.*?\s+"
    rb"-----END (?:TRUSTED |X509 )?CERTIFICATE-----",
    re.DOTALL,
)

_TLS_PROTO_RE = re.compile(
    r"(?<!\S)(-)?(TLSv1(?:[._][0-3])?|SSLv[23]|TLS1\.[0-3])\b",
    re.IGNORECASE,
)

_CIPHER_DIRECTIVE_RE = re.compile(
    r"(?:ssl_ciphers|SSLCipherSuite|CipherString|cipher_suites|ciphers)\s*[=:\s]\s*([^\n;#]+)",
    re.IGNORECASE,
)

_WEAK_CIPHER_TOKENS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|[-_])RC4(?:$|[-_])", re.IGNORECASE), "RC4"),
    (re.compile(r"(?:DES-CBC3|3DES|TRIPLEDES)", re.IGNORECASE), "3DES"),
    (re.compile(r"(?:^|[-_])DES(?:$|[-_])", re.IGNORECASE), "DES"),
    (re.compile(r"(?:^|[-_])MD5(?:$|[-_])", re.IGNORECASE), "MD5"),
]

_SIG_OID_NAMES: dict[str, str] = {
    SignatureAlgorithmOID.RSA_WITH_MD5.dotted_string: "md5WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA1.dotted_string: "sha1WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA256.dotted_string: "sha256WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA384.dotted_string: "sha384WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA512.dotted_string: "sha512WithRSAEncryption",
    SignatureAlgorithmOID.ECDSA_WITH_SHA1.dotted_string: "ecdsa-with-SHA1",
    SignatureAlgorithmOID.ECDSA_WITH_SHA256.dotted_string: "ecdsa-with-SHA256",
    SignatureAlgorithmOID.ECDSA_WITH_SHA384.dotted_string: "ecdsa-with-SHA384",
    SignatureAlgorithmOID.ECDSA_WITH_SHA512.dotted_string: "ecdsa-with-SHA512",
    SignatureAlgorithmOID.DSA_WITH_SHA1.dotted_string: "dsaWithSHA1",
    SignatureAlgorithmOID.DSA_WITH_SHA256.dotted_string: "dsa_with_SHA256",
    SignatureAlgorithmOID.ED25519.dotted_string: "Ed25519",
    SignatureAlgorithmOID.ED448.dotted_string: "Ed448",
    SignatureAlgorithmOID.RSASSA_PSS.dotted_string: "RSASSA-PSS",
}


def _extract_pub_key_info(cert: x509.Certificate) -> tuple[str, int | None, str | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size, None
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC ({pub.curve.name})", pub.curve.key_size, pub.curve.name
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 255, "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448, "Ed448"
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size, None
    return type(pub).__name__, None, None


def _format_general_name(name: x509.GeneralName) -> str:
    if isinstance(name, x509.OtherName):
        return f"{name.type_id.dotted_string}:{name.value.hex()}"
    return str(name.value)


def _resolve_sig_algorithm_name(cert: x509.Certificate) -> str:
    dotted = cert.signature_algorithm_oid.dotted_string
    if dotted in _SIG_OID_NAMES:
        return _SIG_OID_NAMES[dotted]
    try:
        if cert.signature_hash_algorithm is not None:
            return cert.signature_hash_algorithm.name
    except Exception:
        pass
    return dotted


def _cert_to_metadata(cert: x509.Certificate) -> tuple[CertificateMetadata, str | None]:
    pub_alg, key_size, curve = _extract_pub_key_info(cert)
    sig_alg = _resolve_sig_algorithm_name(cert)

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [_format_general_name(name) for name in san_ext.value]
    except x509.ExtensionNotFound:
        pass

    meta = CertificateMetadata(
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
    return meta, curve


def _normalize_proto_hint(proto_raw: str) -> tuple[str, str]:
    upper = proto_raw.upper().replace("_", ".")
    if upper in ("TLSV1", "TLS1.0", "TLSV1.0"):
        return "TLS-1.0", "1.0"
    if upper in ("TLSV1.1", "TLS1.1"):
        return "TLS-1.1", "1.1"
    if upper in ("TLSV1.2", "TLS1.2"):
        return "TLS-1.2", "1.2"
    if upper in ("TLSV1.3", "TLS1.3"):
        return "TLS-1.3", "1.3"
    if upper == "SSLV2":
        return "SSL-2.0", "2.0"
    if upper == "SSLV3":
        return "SSL-3.0", "3.0"
    return proto_raw, proto_raw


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
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            if b"-----BEGIN" in raw and b"CERTIFICATE-----" in raw:
                try:
                    certs.extend(x509.load_pem_x509_certificates(raw))
                except Exception:
                    for block in _PEM_BLOCK_RE.findall(raw):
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
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            for cert in certs:
                meta, curve = _cert_to_metadata(cert)
                findings.append(
                    RawFinding(
                        algorithm_hint=meta.subject_name or "X509",
                        asset_type=AssetType.CERTIFICATE,
                        key_size=meta.key_size,
                        curve=curve,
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

        tls_markers = (
            "ssl_protocols",
            "sslprotocol",
            "ssl_ciphers",
            "sslciphersuite",
            "minprotocol",
            "cipherstring",
            "tls_minimum_protocol_version",
            "tls_maximum_protocol_version",
            "cipher_suites",
            "minversion",
            "tlsv1",
            "sslv",
        )
        lowered = text.lower()
        if not any(kw in lowered for kw in tls_markers):
            return []

        # Strip comments line-by-line before extracting ciphers and protocols
        active_lines: list[tuple[int, str]] = []
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            code = raw_line.split("#", 1)[0].strip()
            if code:
                active_lines.append((idx, code))

        cipher_suites: list[str] = []
        cipher_findings: list[RawFinding] = []
        for idx, code in active_lines:
            for m in _CIPHER_DIRECTIVE_RE.finditer(code):
                raw_ciphers = m.group(1).strip().strip("\"'[]")
                for part in re.split(r"[:,\s]+", raw_ciphers):
                    token = part.strip().strip("\"'")
                    if (
                        not token
                        or token.startswith("!")
                        or token.startswith("-")
                        or token.upper() in ("HIGH", "MEDIUM", "LOW", "ALL")
                    ):
                        continue
                    cipher_suites.append(token)
                    for pat, weak_alg in _WEAK_CIPHER_TOKENS:
                        if pat.search(token):
                            cipher_findings.append(
                                RawFinding(
                                    algorithm_hint=weak_alg,
                                    asset_type=AssetType.ALGORITHM,
                                    occurrence=Occurrence(
                                        location=loc,
                                        line=idx,
                                        symbol=token,
                                        layer_digest=layer_digest,
                                        source_kind=SourceKind.TLS_CONFIG,
                                        confidence=Confidence.HIGH,
                                        snippet=code[:200],
                                        rule_id="tls-config-weak-cipher",
                                    ),
                                )
                            )

        findings: list[RawFinding] = list(cipher_findings)
        for idx, code in active_lines:
            for m in _TLS_PROTO_RE.finditer(code):
                if m.group(1) == "-":
                    # Negated protocol (e.g. -SSLv2 -SSLv3 -TLSv1.1) is disabled
                    continue
                proto_raw = m.group(2)
                alg_hint, proto_ver = _normalize_proto_hint(proto_raw)
                findings.append(
                    RawFinding(
                        algorithm_hint=alg_hint,
                        asset_type=AssetType.PROTOCOL,
                        protocol_version=proto_ver,
                        cipher_suites=cipher_suites,
                        occurrence=Occurrence(
                            location=loc,
                            line=idx,
                            symbol=proto_raw,
                            layer_digest=layer_digest,
                            source_kind=SourceKind.TLS_CONFIG,
                            confidence=Confidence.HIGH,
                            snippet=code[:200],
                            rule_id="tls-config-protocol",
                        ),
                    )
                )
        return findings
