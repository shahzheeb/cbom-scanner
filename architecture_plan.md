# `cbom-scanner` — Architecture & Implementation Plan (v1)

## 1. Design Summary

| Dimension | Decision |
| --- | --- |
| **Scope** | Source code & dependency manifests + compiled native binaries & container images (+ X.509 certs & TLS configs found within) |
| **Runtime & Packaging** | Python 3.11+ CLI managed with `uv` (`hatchling`), `typer`, `rich`, `pydantic`, `ruff`, `mypy`, `pytest` |
| **Source Ecosystems (v1)** | Python, JavaScript/TypeScript, Go, Rust |
| **Binary & Artifact Formats (v1)** | ELF, PE, Mach-O (via LIEF) + OCI/Docker tarballs & local Docker/Podman daemon (optional registry fallback) + X.509 certs (`.pem`, `.crt`, `.der`) & TLS configs |
| **Detection Depth** | Tree-sitter AST + intra-procedural constant/variable resolution + dependency manifests + stripped-binary OID & crypto-constant scanning |
| **Enrichment & Policy** | Classical security bits, NIST Quantum Security Level (0–5), risk tags (`broken`, `weak`, `quantum-vulnerable`, `quantum-safe`), configurable CI `fail-on` policy (presets + YAML) |
| **Outputs & Aggregation** | Deduplicated CycloneDX 1.6 CBOM JSON (primary) with merged multi-source `evidence.occurrences` and confidence (`high`/`medium`/`low`), Rich CLI table, SARIF 2.1.0, Markdown report |
| **CLI Suite** | `scan`, `check`, `diff`, `validate`, `rules` |

---

## 2. Package Layout

```text
cbom-scanner/
├── pyproject.toml
├── README.md
├── rules/                          # Built-in YAML rule packs & schemas
│   ├── catalog/                    # Canonical algorithm & PQC metadata
│   │   └── algorithms.yaml
│   ├── source/                     # Language AST & pattern rule packs
│   │   ├── python.yaml
│   │   ├── javascript.yaml
│   │   ├── go.yaml
│   │   └── rust.yaml
│   ├── dependencies/               # Crypto package -> algorithm mappings
│   │   └── packages.yaml
│   ├── binary/                     # Symbols, linked libs, ASN.1 OIDs, byte constants
│   │   └── signatures.yaml
│   └── policies/                   # Built-in CI/PQC policy presets
│       ├── baseline.yaml
│       ├── strict.yaml
│       └── pqc-ready.yaml
├── schemas/
│   └── bom-1.6.schema.json         # Bundled CycloneDX 1.6 schema for offline `validate` & tests
├── src/
│   └── cbom_scanner/
│       ├── __init__.py
│       ├── cli.py                  # Typer CLI: scan, check, diff, validate, rules
│       ├── models.py               # Internal Finding, Asset, Occurrence, Policy, ScanResult models
│       ├── catalog.py              # Algorithm metadata & PQC/risk enrichment engine
│       ├── aggregator.py           # Canonical deduplication, evidence merging, confidence scoring
│       ├── orchestrator.py         # Target auto-detection, parallel scanning, exclusions
│       ├── rules_loader.py         # Load & validate built-in + custom YAML rule packs
│       ├── scanners/
│       │   ├── base.py             # Scanner protocol & shared helpers
│       │   ├── source_ast.py       # Tree-sitter AST + intra-procedural constant resolver
│       │   ├── manifests.py        # pyproject/requirements/package.json/go.mod/Cargo.toml
│       │   ├── binary_lief.py      # ELF/PE/Mach-O symbols, imports, sections, OIDs, S-boxes
│       │   ├── certs_tls.py        # X.509 PEM/DER/CRT & nginx/OpenSSL/Envoy TLS config parser
│       │   └── oci_container.py    # OCI/Docker tar layers, whiteouts, daemon/registry adapter
│       ├── exporters/
│       │   ├── cyclonedx.py        # CycloneDX 1.6 CBOM serializer + JSON Schema validator
│       │   ├── sarif.py            # SARIF 2.1.0 exporter for CI code scanning
│       │   ├── markdown.py         # Human-readable Markdown audit report
│       │   └── terminal.py         # Rich summary tables & diff view
│       └── policy.py               # Policy evaluator (presets + custom YAML rules + exit codes)
└── tests/
    ├── fixtures/                   # Sample source repos, manifests, certs, compiled binaries, OCI tars
    ├── test_source_ast.py
    ├── test_manifests.py
    ├── test_binary_lief.py
    ├── test_certs_tls.py
    ├── test_oci_container.py
    ├── test_aggregator_catalog.py
    ├── test_cyclonedx_schema.py
    ├── test_policy_diff.py
    └── test_cli.py
```

---

## 3. Core Architecture & Data Flow

```text
Target (dir / binary / OCI tar / image ref)
  │
  ├─► Orchestrator (detect target type, walk files with .gitignore/excludes)
  │     ├── SourceASTScanner      (Tree-sitter + local const/var resolver: Py, JS/TS, Go, Rust)
  │     ├── ManifestScanner       (pyproject.toml, requirements.txt, package.json/lock, go.mod, Cargo.toml/lock)
  │     ├── BinaryLIEFScanner     (ELF/PE/Mach-O: linked libs, symbols, ASN.1 OIDs, AES/SHA/ChaCha/Curve constants)
  │     ├── CertsTLSScanner       (X.509 PEM/DER/CRT + nginx/OpenSSL/TLS config directives)
  │     └── OCIContainerScanner   (OCI/Docker tar or daemon export -> layer unpack w/ whiteouts -> delegates to above)
  │
  ├─► Catalog & Enrichment (`catalog.py`)
  │     └── Maps raw finding -> canonical algorithm ID, primitive, mode, key/digest size,
  │         classical security bits, NIST quantum security level, risk tags
  │
  ├─► Aggregator (`aggregator.py`)
  │     └── Deduplicates by canonical asset key; merges `evidence.occurrences`
  │         (file:line, symbol, binary offset, OCI layer); computes overall confidence
  │
  ├─► Policy Engine (`policy.py`)
  │     └── Evaluates findings against preset or custom YAML rules -> pass/warn/fail
  │
  └─► Exporters (`cyclonedx.py`, `sarif.py`, `markdown.py`, `terminal.py`)
        └── Emits validated CycloneDX 1.6 CBOM JSON + optional SARIF/Markdown/Rich table
```

---

## 4. Key Implementation Details

1. **Intra-procedural Constant Resolution (`source_ast.py`)**:
   - Uses Tree-sitter per-language grammars to parse functions/methods, build a lightweight local symbol table of literal assignments (`const`/`let`/`var`/Python assignment/`let` in Rust/`const`/`:=` in Go), and resolve identifier arguments inside crypto API call sites (e.g., `KEY_SIZE = 1024; rsa.generate_private_key(key_size=KEY_SIZE)`).
2. **Stripped-Binary Resilience (`binary_lief.py`)**:
   - Inspects imported symbols and dynamically linked libraries via LIEF (`libcrypto`, `bcrypt.dll`, `Security.framework`, etc.).
   - Scans `.rodata`/`.rdata`/`__const` sections for known ASN.1 DER OIDs (RSA, ECDSA P-256/P-384, Ed25519, SHA-256, ML-KEM, etc.) and canonical cryptographic byte signatures (AES forward S-box, SHA-256 initial `K` round constants, SHA-1/MD5 magic constants, ChaCha20 `"expand 32-byte k"`, Curve25519 prime).
3. **OCI/Docker Container Scanning (`oci_container.py`)**:
   - Parses `manifest.json` (Docker save) and `index.json` / `oci-layout` (OCI image layout), applies layer whiteouts (`.wh.*`) safely against path traversal into a temporary extraction directory, tags every finding with its originating OCI layer digest, and optionally invokes `docker`/`podman save` or `skopeo copy` when given an image reference.
4. **CycloneDX 1.6 CBOM Compliance (`cyclonedx.py`)**:
   - Generates spec-compliant `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, components with `type: "cryptographic-asset"` and `cryptoProperties` (`assetType`, `algorithmProperties`, `certificateProperties`, `oid`), `evidence.occurrences`, and validates outputs against the bundled official CycloneDX 1.6 JSON schema.

---

## 5. Verification Plan

- Unit & integration tests (`pytest`) covering every language scanner (including constant propagation), dependency manifest format, real compiled Mach-O binary scanning, X.509 & TLS config parsing, OCI/Docker tar layer scanning, policy evaluation, `diff`, and CLI invocations.
- Strict JSON Schema validation of generated CycloneDX 1.6 CBOMs against `bom-1.6.schema.json`.
- Static checks: `ruff check`, `ruff format --check`, and `mypy src/`.

---

## 6. Next Steps (v2 Roadmap)

When returning to extend `cbom-scanner`, prioritize these next steps:

1. **Additional Language & Artifact Coverage**:
   - **Java / Kotlin**: Add `tree-sitter-java`/`tree-sitter-kotlin` rules (JCA/JCE `Cipher.getInstance`, `MessageDigest.getInstance`, BouncyCastle) and `.jar`/`.war` archive + `pom.xml`/`build.gradle` manifest scanning.
   - **C / C++**: Add `tree-sitter-c`/`tree-sitter-cpp` rules for OpenSSL (`EVP_*`), BoringSSL, libsodium, wolfSSL, and mbedTLS.
   - **Keystores & SSH Keys**: Parse PKCS#12 (`.p12`/`.pfx`), JKS (`.jks`), and OpenSSH public/private keys (`.pub`).
2. **Deeper Static & Binary Analysis**:
   - **Cross-file / Inter-procedural Taint**: Optionally integrate `semgrep` / `opengrep` or build a lightweight cross-module constant/config resolver (e.g., algorithm names loaded from config files or constants module).
   - **Disassembly-Assisted Binary Inspection**: Add optional `capstone` pass on Mach-O/ELF/PE call sites (e.g., recovering key-size arguments passed in registers to `RSA_generate_key_ex` or `EVP_CIPHER_CTX_set_key_length` in stripped binaries).
   - **ELF & PE Synthetic/Cross-Compiled Fixtures**: Add Linux ELF and Windows PE binary test fixtures alongside the compiled Mach-O test.
3. **Direct OCI Registry & SBOM Integration**:
   - **Pure-Python OCI Registry Pull**: Support pulling manifests and layers directly over HTTPS (`oras`/`oci` registry v2 API) when `docker`/`podman`/`skopeo` are not installed.
   - **SBOM + CBOM Correlation**: Add optional integration with `syft` or CycloneDX `bom-ref` linking (`dependsOn`) to tie cryptographic assets directly to the software packages/binaries that introduce them.
4. **Live Infrastructure & CI Integrations**:
   - **Live TLS/SSH Endpoint Probe** (optional subcommand e.g. `cbom-scanner probe <host:port>`): Inspect negotiated TLS versions, cipher suites, key-exchange groups (including hybrid PQC `X25519MLKEM768`), and server certificate chains.
   - **GitHub Action / Pre-commit Hook**: Package a reusable GitHub Action workflow uploading SARIF + CycloneDX CBOM artifacts and gating PRs via `--policy`.
