"""Core Pydantic data models for cbom-scanner."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from cbom_scanner import __version__


class Confidence(StrEnum):
    """Detection confidence level."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RiskLevel(StrEnum):
    """Cryptographic risk and quantum-readiness classification."""

    BROKEN = "broken"
    WEAK = "weak"
    QUANTUM_VULNERABLE = "quantum_vulnerable"
    QUANTUM_SAFE = "quantum_safe"
    UNKNOWN = "unknown"


class AssetType(StrEnum):
    """CycloneDX 1.6 cryptoProperties.assetType values."""

    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"


class Primitive(StrEnum):
    """CycloneDX 1.6 algorithmProperties.primitive values."""

    DRBG = "drbg"
    MAC = "mac"
    BLOCK_CIPHER = "block-cipher"
    STREAM_CIPHER = "stream-cipher"
    AE = "ae"
    HASH = "hash"
    PKE = "pke"
    SIGNATURE = "signature"
    KDF = "kdf"
    KEY_AGREE = "key-agree"
    KEM = "kem"
    XOF = "xof"
    COMBINER = "combiner"
    OTHER = "other"
    UNKNOWN = "unknown"


class SourceKind(StrEnum):
    """Originating scanner/evidence mechanism."""

    SOURCE_AST = "source_ast"
    DEPENDENCY_MANIFEST = "dependency_manifest"
    BINARY_SYMBOL = "binary_symbol"
    BINARY_LIBRARY = "binary_library"
    BINARY_OID = "binary_oid"
    BINARY_CONSTANT = "binary_constant"
    CERTIFICATE = "certificate"
    TLS_CONFIG = "tls_config"
    OCI_LAYER = "oci_layer"


class CertificateMetadata(BaseModel):
    """Parsed X.509 certificate metadata."""

    subject_name: str | None = None
    issuer_name: str | None = None
    not_valid_before: str | None = None
    not_valid_after: str | None = None
    signature_algorithm: str | None = None
    public_key_algorithm: str | None = None
    key_size: int | None = None
    fingerprint_sha256: str | None = None
    subject_alternative_names: list[str] = Field(default_factory=list)


class Occurrence(BaseModel):
    """Single location/evidence occurrence for a cryptographic finding."""

    location: str
    line: int | None = None
    column: int | None = None
    offset: int | None = None
    symbol: str | None = None
    layer_digest: str | None = None
    source_kind: SourceKind
    confidence: Confidence
    snippet: str | None = None
    rule_id: str | None = None


class RawFinding(BaseModel):
    """Unaggregated finding produced by an individual scanner."""

    algorithm_hint: str
    asset_type: AssetType = AssetType.ALGORITHM
    key_size: int | None = None
    mode: str | None = None
    padding: str | None = None
    curve: str | None = None
    oid: str | None = None
    protocol_version: str | None = None
    cipher_suites: list[str] = Field(default_factory=list)
    certificate_metadata: CertificateMetadata | None = None
    occurrence: Occurrence
    metadata: dict[str, Any] = Field(default_factory=dict)


class CryptoAsset(BaseModel):
    """Enriched and deduplicated cryptographic asset."""

    bom_ref: str
    canonical_id: str
    name: str
    asset_type: AssetType
    primitive: Primitive | None = None
    parameter_set_identifier: str | None = None
    mode: str | None = None
    padding: str | None = None
    curve: str | None = None
    oid: str | None = None
    crypto_functions: list[str] = Field(default_factory=list)
    classical_security_level: int | None = None
    nist_quantum_security_level: int | None = None
    risk_level: RiskLevel = RiskLevel.UNKNOWN
    risk_tags: list[str] = Field(default_factory=list)
    recommendation: str | None = None
    confidence: Confidence = Confidence.MEDIUM
    occurrences: list[Occurrence] = Field(default_factory=list)
    certificate_properties: CertificateMetadata | None = None
    protocol_properties: dict[str, Any] | None = None


class ScanResult(BaseModel):
    """Complete result of a cbom-scanner run."""

    target: str
    target_type: str
    scanned_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    scanner_version: str = __version__
    assets: list[CryptoAsset] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)


class PolicySeverity(StrEnum):
    """Policy rule enforcement severity."""

    FAIL = "fail"
    WARN = "warn"
    INFO = "info"


class PolicyRuleMatch(BaseModel):
    """Match criteria for a policy rule."""

    risk_levels: list[RiskLevel] = Field(default_factory=list)
    algorithms: list[str] = Field(default_factory=list)
    primitives: list[Primitive] = Field(default_factory=list)
    min_classical_bits: int | None = None
    max_nist_quantum_level: int | None = None
    min_confidence: Confidence | None = None


class PolicyRule(BaseModel):
    """Single policy rule."""

    id: str
    description: str
    severity: PolicySeverity = PolicySeverity.FAIL
    match: PolicyRuleMatch


class PolicyConfig(BaseModel):
    """Policy specification loaded from preset or YAML file."""

    name: str
    description: str = ""
    rules: list[PolicyRule] = Field(default_factory=list)


class PolicyViolation(BaseModel):
    """Triggered policy rule against a detected CryptoAsset."""

    rule_id: str
    severity: PolicySeverity
    description: str
    asset_bom_ref: str
    asset_name: str
    risk_level: RiskLevel
    occurrence_count: int


class PolicyEvaluation(BaseModel):
    """Overall result of evaluating a PolicyConfig against assets."""

    policy_name: str
    passed: bool
    fail_count: int = 0
    warn_count: int = 0
    info_count: int = 0
    violations: list[PolicyViolation] = Field(default_factory=list)
