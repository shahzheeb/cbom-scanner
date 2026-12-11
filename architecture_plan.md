# `cbom-scanner` — Architecture & Implementation Plan (v1)

## 1. Design Summary

| Dimension | Decision |
| --- | --- |
| **Scope** | Source code & dependency manifests + compiled native binaries & container images (+ X.509 certs & TLS configs found within) |
| **Runtime & Packaging** | Python 3.11+ CLI managed with `uv` (`hatchling`), `typer`, `rich`, `pydantic`, `ruff`, `mypy`, `pytest` |
| **Source Ecosystems (v1)** | Python, JavaScript/TypeScript, Go, Rust |
| **Binary & Artifact Formats (v1)** | ELF, PE, Mach-O (via LIEF) + OCI/Docker tarballs & local Docker/Podman daemon (optional `docker`/`skopeo` registry fallback) + X.509 certs (`.pem`, `.crt`, `.cer`, `.der`) & TLS configs |
| **Detection Depth** | Tree-sitter AST + intra-procedural constant/variable resolution + dependency manifests + stripped-binary OID & crypto-constant scanning |
| **Enrichment & Policy** | Classical security bits, NIST Quantum Security Level (0–5), `RiskLevel` (`broken`, `weak`, `quantum_vulnerable`, `quantum_safe`, `unknown`) + `risk_tags`, configurable CI `fail-on` policy (presets + YAML) |
| **Outputs & Aggregation** | Deduplicated CycloneDX 1.6 CBOM JSON (primary) with merged multi-source `evidence.occurrences` and confidence (`high`/`medium`/`low`), Rich CLI table, SARIF 2.1.0, Markdown report |
| **CLI Suite** | `scan`, `check`, `diff`, `validate`, `rules`, `version` |

---

## 2. Package Layout

```text
cbom-scanner/
├── AGENTS.md
├── LICENSE
├── pyproject.toml
├── README.md
├── architecture_plan.md
├── sample_output/
│   ├── student-api-cbom.json       # Reference CycloneDX 1.6 CBOM from student-api:latest
│   └── student-api-table.txt       # Reference Rich CLI table output from student-api:latest
├── src/
│   └── cbom_scanner/
│       ├── __init__.py
│       ├── cli.py                  # Typer CLI: scan, check, diff, validate, rules, version
│       ├── models.py               # Internal Finding, Asset, Occurrence, Policy, ScanResult models
│       ├── catalog.py              # Algorithm metadata & PQC/risk enrichment engine
│       ├── aggregator.py           # Canonical deduplication, evidence merging, confidence scoring
│       ├── orchestrator.py         # Target auto-detection, parallel dir walk, exclusions
│       ├── rules_loader.py         # Load & validate built-in + custom YAML rule packs
│       ├── rules/                  # Bundled YAML rule packs & policies
│       │   ├── catalog/
│       │   │   └── algorithms.yaml
│       │   ├── source/
│       │   │   ├── python.yaml
│       │   │   ├── javascript.yaml
│       │   │   ├── go.yaml
│       │   │   └── rust.yaml
│       │   ├── dependencies/
│       │   │   └── packages.yaml
│       │   ├── binary/
│       │   │   └── signatures.yaml
│       │   └── policies/
│       │       ├── baseline.yaml
│       │       ├── strict.yaml
│       │       └── pqc-ready.yaml
│       ├── schemas/                # Bundled JSON schemas for offline `validate` & tests
│       │   ├── bom-1.6.schema.json
│       │   ├── jsf-0.82.schema.json
│       │   └── spdx.schema.json
│       ├── scanners/
│       │   ├── base.py             # Scanner context & shared helpers
│       │   ├── source_ast.py       # Tree-sitter AST + intra-procedural constant resolver
│       │   ├── manifests.py        # pyproject/uv.lock/requirements/package.json/package-lock/go.mod/Cargo
│       │   ├── binary_lief.py      # ELF/PE/Mach-O symbols, imports, sections, OIDs, byte constants
│       │   ├── certs_tls.py        # X.509 PEM/DER/CRT & Nginx/Apache/OpenSSL/Envoy TLS config parser
│       │   └── oci_container.py    # OCI/Docker tar layers, whiteouts, daemon/registry adapter
│       ├── exporters/
│       │   ├── cyclonedx.py        # CycloneDX 1.6 CBOM serializer + JSON Schema validator
│       │   ├── sarif.py            # SARIF 2.1.0 exporter for CI code scanning
│       │   ├── markdown.py         # Human-readable Markdown audit report
│       │   └── terminal.py         # Rich summary tables & diff view
│       └── policy.py               # Policy evaluator (presets + custom YAML rules + exit codes)
└── tests/
    ├── test_aggregator_catalog.py
    ├── test_binary_lief.py
    ├── test_certs_tls.py
    ├── test_cyclonedx_schema.py
    ├── test_manifests.py
    ├── test_oci_container.py
    ├── test_policy_diff_cli.py
    └── test_source_ast.py
```

---

## 3. Core Architecture & Data Flow

```text
Target (dir / file / binary / OCI tar / image ref)
  │
  ├─► Orchestrator (detect target type, parallel dir walk with DEFAULT_EXCLUDE_DIRS/--exclude;
  │     │           sequential layer-file scan for OCI tarballs with --exclude support)
  │     ├── SourceASTScanner      (Tree-sitter + local const/var resolver: Py, JS/TS, Go, Rust)
  │     ├── ManifestScanner       (pyproject.toml, uv.lock, requirements*.txt, package*.json, go.mod, Cargo.*)
  │     ├── BinaryLIEFScanner     (ELF/PE/Mach-O: linked libs, symbols, ASN.1 OIDs, AES/SHA/MD5/ChaCha/Curve25519)
  │     ├── CertsTLSScanner       (X.509 PEM/DER/CRT + Nginx/Apache/OpenSSL/Envoy TLS config directives)
  │     └── OCIContainerScanner   (OCI/Docker tar or daemon export -> layer unpack w/ whiteouts -> delegates to above)
  │
  ├─► Catalog & Enrichment (`catalog.py`)
  │     └── Maps raw finding -> canonical algorithm/protocol/cert ID, primitive, mode, key/digest size,
  │         classical security bits, NIST quantum security level, RiskLevel & risk_tags
  │
  ├─► Aggregator (`aggregator.py`)
  │     └── Deduplicates by canonical (asset_type, canonical_id); merges `evidence.occurrences`
  │         (file:line, symbol, binary offset, OCI layer); computes overall confidence
  │
  ├─► Policy Engine (`policy.py`)
  │     └── Evaluates assets against preset or custom YAML rules -> pass/warn/fail
  │
  └─► Exporters (`cyclonedx.py`, `sarif.py`, `markdown.py`, `terminal.py`)
        └── Emits validated CycloneDX 1.6 CBOM JSON + optional SARIF/Markdown/Rich table (terminal & Markdown include PolicyEvaluation)
```

---

## 4. Key Implementation Details

1. **Intra-procedural Constant Resolution (`source_ast.py`)**:
   - Uses Tree-sitter per-language grammars to parse functions/methods, maintain function-scoped symbol tables across control-flow blocks, track module/symbol import aliases (`Python`, `JS/TS`, `Go`, `Rust`), and resolve literal/object/template arguments inside crypto API call sites (e.g., `KEY_SIZE = 1024; rsa.generate_private_key(key_size=KEY_SIZE)`).
2. **Stripped-Binary Resilience (`binary_lief.py`)**:
   - Inspects imported symbols and dynamically linked libraries via LIEF (`libcrypto`, `bcrypt.dll`, `Security.framework`, etc.).
   - Scans `.rodata`/`.rdata`/`__const` sections for known ASN.1 DER OIDs (RSA, ECDSA P-256/P-384, Ed25519, SHA-256, ML-KEM, etc.) and canonical cryptographic byte signatures (AES forward S-box, SHA-256 `K` round constants LE/BE, SHA-1 `H[0..3]` LE, MD5 `T[0..3]` LE, ChaCha20 `"expand 32-byte k"`, Curve25519 prime).
3. **OCI/Docker Container Scanning (`oci_container.py`)**:
   - Parses `manifest.json` (`blobs/<alg>/<hex>` and legacy `<hex>/layer.tar`) and `index.json` / `oci-layout` (selecting image manifests with layers), applies layer whiteouts (`.wh.*`, `.wh..wh..opq`) safely against path traversal into a temporary extraction directory, tags every finding with its originating OCI layer digest, and optionally invokes `docker`/`podman save` or `skopeo copy` when given an image reference.
4. **CycloneDX 1.6 CBOM Compliance (`cyclonedx.py`)**:
   - Generates spec-compliant `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, components with `type: "cryptographic-asset"` and `cryptoProperties` (`assetType`, `algorithmProperties`, `certificateProperties`, `protocolProperties`, `oid`), `evidence.occurrences`, and validates outputs against the bundled official CycloneDX 1.6 JSON schemas.

---

## 5. Verification Plan

- Unit & integration tests (`pytest`) covering all source AST languages (including constant propagation, import aliases, and scope rules), all 8 dependency manifest/lockfile formats, compiled binary scanning, X.509 & TLS config parsing, OCI/Docker tar layer & daemon scanning, catalog/aggregator logic, policy evaluation, `diff`, exporters, and CLI invocations.
- Strict JSON Schema validation of generated CycloneDX 1.6 CBOMs against `bom-1.6.schema.json`.
- Static checks: `uv run ruff check src tests`, `uv run ruff format --check src tests`, and `uv run mypy src`.

---

## 6. Next Steps (v2 Roadmap)

When returning to extend `cbom-scanner`, prioritize these next steps:

1. **Additional Language & Artifact Coverage**:
   - **Java / Kotlin**: Add `tree-sitter-java`/`tree-sitter-kotlin` rules (JCA/JCE `Cipher.getInstance`, `MessageDigest.getInstance`, BouncyCastle) and `.jar`/`.war` archive + `pom.xml`/`build.gradle` manifest scanning.
   - **C / C++**: Add `tree-sitter-c`/`tree-sitter-cpp` rules for OpenSSL (`EVP_*`), BoringSSL, libsodium, wolfSSL, and mbedTLS.
   - **Keystores & SSH Keys**: Parse PKCS#12 (`.p12`/`.pfx`), JKS (`.jks`), and OpenSSH public/private keys (`.pub`).
2. **Deeper Static & Binary Analysis**:
   - **`.gitignore` & Cross-file Taint**: Honor nested `.gitignore` rules during directory walks, and optionally integrate `semgrep`/`opengrep` or a cross-module constant/config resolver.
   - **Disassembly-Assisted Binary Inspection**: Add optional `capstone` pass on Mach-O/ELF/PE call sites (e.g., recovering key-size arguments passed in registers in stripped binaries).
   - **ELF & PE Fixtures**: Add Linux ELF and Windows PE binary test fixtures alongside the compiled Mach-O test.
3. **Direct OCI Registry & SBOM Integration**:
   - **Pure-Python OCI Registry Pull**: Support pulling manifests and layers directly over HTTPS (OCI Registry v2 API) when `docker`/`podman`/`skopeo` are not installed.
   - **SBOM + CBOM Correlation**: Add optional integration with `syft` or CycloneDX `bom-ref` linking (`dependsOn`) to tie cryptographic assets directly to the software packages/binaries that introduce them.
4. **Live Infrastructure & CI Integrations**:
   - **Live TLS/SSH Endpoint Probe** (`cbom-scanner probe <host:port>`): Inspect negotiated TLS versions, cipher suites, key-exchange groups (including hybrid PQC `X25519MLKEM768`), and server certificate chains.
   - **GitHub Action / Pre-commit Hook**: Package a reusable GitHub Action workflow uploading SARIF + CycloneDX CBOM artifacts and gating PRs via `--policy`.
