# cbom-scanner

Hybrid Cryptography Bill of Materials (CBOM) scanner producing **CycloneDX 1.6** CBOMs from source code, dependency manifests, compiled binaries (ELF/PE/Mach-O), X.509 certificates/TLS configs, and OCI/Docker container images.

## Features

- **Source AST + Constant Resolution** (`tree-sitter`): Python, JavaScript/TypeScript, Go, and Rust with intra-procedural variable/constant resolution, control-flow block propagation, and module/symbol import alias tracking.
- **Dependency Manifests & Lockfiles**: `pyproject.toml` (PEP 621 & Poetry), `requirements*.txt`, `uv.lock`, `package.json`, `package-lock.json` (v1/v2/v3), `go.mod` (including `/v2+` suffixes), `Cargo.toml` (including workspace & renamed crates), and `Cargo.lock`.
- **Compiled Binaries** (`lief`): ELF, PE, and Mach-O linked libraries, imported/exported symbols, ASN.1 DER OIDs, and stripped-binary cryptographic constants (AES S-box, SHA-256 `K` constants LE/BE, SHA-1 `H` constants, MD5 `T` constants, ChaCha20 sigma, Curve25519 prime).
- **X.509 Certificates & TLS Configs**: `.pem`/`.crt`/`.cer`/`.der` certificate parsing plus Nginx, Apache, OpenSSL, and Envoy TLS protocol & cipher directive extraction (ignoring negated `-SSLv2`/`-TLSv1.1` tokens and commented lines; flagging weak ciphers).
- **OCI / Docker Container Images**: Docker `manifest.json` (`blobs/sha256/...` and legacy layer layouts) and OCI `index.json` tarball layer unpacking with whiteout handling, plus `docker`/`podman`/`skopeo` image reference export.
- **PQC Enrichment & Policy Gating**: Classical security bits, NIST Quantum Security Levels (`0–5`), `RiskLevel` classification (`broken`, `weak`, `quantum_vulnerable`, `quantum_safe`, `unknown`), and built-in `baseline`, `strict`, `pqc-ready` or custom YAML policies.
- **Outputs**: CycloneDX 1.6 CBOM JSON (validated against bundled `bom-1.6.schema.json`), SARIF 2.1.0, Markdown report, and Rich CLI tables.

> **Directory vs. Container Exclusion Scope:** Directory scans automatically skip common build/dependency directories (`DEFAULT_EXCLUDE_DIRS`: `.git`, `node_modules`, `.venv`, `venv`, `target`, `dist`, `build`, caches) plus `--exclude` patterns. OCI container image scans inspect the entire extracted rootfs (including `node_modules`, OpenSSL `libcrypto`, and `/etc/ssl/certs`) so runtime crypto dependencies are captured, while still honoring any `--exclude` patterns you pass.

## Installation

Requires **Python 3.11+** (tested on Python 3.12):

```bash
uv sync
```

- **Optional external tools:** `docker`, `podman`, or `skopeo` (for scanning image references without pre-exporting a `.tar` archive); `cc` and `strip` (for running the compiled Mach-O/native binary test in `tests/test_binary_lief.py`).

## Usage & CLI Reference

### Common Examples

```bash
# Scan a repository and emit CycloneDX 1.6 CBOM JSON to stdout or file
uv run cbom-scanner scan ./path/to/repo --output cbom.json

# Scan a binary or OCI/Docker tarball with Rich table output and strict policy check
uv run cbom-scanner scan ./image.tar --format table --policy strict

# Scan a local Docker image (already present in Docker/Podman/Rancher Desktop) without pulling
uv run cbom-scanner scan student-api:latest --no-pull --format table

# Scan a remote Docker/OCI image (pulls via docker/podman/skopeo if not cached locally)
uv run cbom-scanner scan nginx:alpine --format table
uv run cbom-scanner scan ghcr.io/org/app:v1.0.0 --output cbom.json

# Exclude container OS/vendor paths or export SARIF/Markdown reports
uv run cbom-scanner scan ./image.tar --exclude "usr/*" --exclude "etc/*" --format markdown --output report.md
uv run cbom-scanner scan ./path/to/repo --format sarif --output cbom.sarif

# Validate a CBOM against the bundled CycloneDX 1.6 JSON Schema
uv run cbom-scanner validate cbom.json

# Evaluate an existing CBOM against a policy or ad-hoc risk levels
uv run cbom-scanner check cbom.json --policy pqc-ready
uv run cbom-scanner check cbom.json --fail-on broken --fail-on weak

# Diff two CBOMs to track cryptographic & PQC migration progress
uv run cbom-scanner diff cbom_v1.json cbom_v2.json --format markdown

# Inspect loaded detection rules, policy presets, and CLI version
uv run cbom-scanner rules list
uv run cbom-scanner rules policies
uv run cbom-scanner version
```

### Commands & Options

| Command | Arguments | Options & Defaults |
| --- | --- | --- |
| `scan` | `TARGET` (dir, file, binary, `.tar`, or image ref) | `-f`/`--format` (`cbom` \| `sarif` \| `markdown` \| `table`, default `cbom`), `-o`/`--output PATH`, `-p`/`--policy NAME\|PATH`, `--fail-on LEVEL` (repeatable: `broken`, `weak`, `quantum_vulnerable`, `quantum_safe`, `unknown`; defaults to `baseline` if `--policy` omitted), `-e`/`--exclude GLOB` (repeatable), `--rules-dir PATH`, `--no-pull` |
| `check` | `CBOM_FILE` | `-p`/`--policy NAME\|PATH` (default `baseline`), `--fail-on LEVEL` (repeatable), `--rules-dir PATH` |
| `validate` | `CBOM_FILE` | Validates against bundled CycloneDX 1.6 schemas (`bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`) |
| `diff` | `OLD_CBOM` `NEW_CBOM` | `-f`/`--format` (`table` \| `json` \| `markdown`, default `table`) |
| `rules list` | — | `--rules-dir PATH` |
| `rules policies` | — | — |
| `version` | — | — |

### Exit Codes

- **`0`**: Success (and policy check passed, if enabled).
- **`1`**: Fatal error (missing/unreadable input file, invalid JSON/YAML/policy, CycloneDX schema validation error, or scan failure with zero detected assets).
- **`2`**: Policy evaluation failed (at least one `severity: fail` violation or `--fail-on` match).

## Sample Output

The [sample_output/](sample_output/) directory contains a reference scan generated from a local `student-api:latest` (Alpine + Node.js) Docker image:

- [sample_output/student-api-cbom.json](sample_output/student-api-cbom.json) — Schema-validated CycloneDX 1.6 CBOM JSON.
- [sample_output/student-api-table.txt](sample_output/student-api-table.txt) — Wide-column Rich terminal summary table (`COLUMNS=140`).

## Confidence & Risk Classification

### Confidence (`high`, `medium`, `low`)

Each scanner/rule assigns a confidence score per occurrence, and the aggregator assigns each deduplicated asset the **highest** confidence across its merged occurrences (`high > medium > low`):

| Evidence Source | Typical Confidence | Rationale |
| --- | --- | --- |
| **Source AST call sites** (`src/cbom_scanner/rules/source/*.yaml`) | `high` (`medium` for heuristic Go calls & non-crypto PRNGs) | Direct cryptographic API invocation or resolved local constant; `go-gcm`/`go-cbc`/`rand.Read` and `Math.random`/`random.*` are `medium` |
| **Dependency manifests** (`src/cbom_scanner/rules/dependencies/packages.yaml`) | `high` / `medium` / `low` | `high` for single-algorithm libraries (`bcrypt`, `ml-kem`); `medium`/`low` for multi-algorithm suites (`cryptography`, `ring`) |
| **Binary symbols & ASN.1 DER OIDs** (`src/cbom_scanner/rules/binary/signatures.yaml`) | `high` | Explicit imported/exported symbol (`EVP_aes_256_gcm`) or exact DER OID byte sequence |
| **Binary linked libs, byte constants & stripped strings** | `medium` (`low` for broad OS frameworks) | Linked library (`libcrypto`), S-box/round constant match, or embedded Go package string |
| **X.509 certificates & TLS configs** | `high` | Parsed certificate fields or explicit TLS protocol/cipher directives |

### Risk Level (`broken`, `weak`, `quantum_vulnerable`, `quantum_safe`, `unknown`)

- **Algorithms & Protocols** (defined in `src/cbom_scanner/rules/catalog/algorithms.yaml` and `src/cbom_scanner/catalog.py`):
  - **`broken`**: Cryptographically broken or disallowed (`MD4`, `MD5`, `SHA-1`, `DES`, `3DES`, `RC2`, `RC4`, `AES-*-ECB`, `HMAC-MD5`, `RSA < 2048`, `PRNG-NON-CRYPTO`, `SSL 2.0`/`3.0`, `TLS 1.0`/`1.1`).
  - **`weak`**: Legacy or unauthenticated constructions (`AES-*-CBC`/`CFB`/`OFB`, `HMAC-SHA1`, `Blowfish`, `DSA`).
  - **`quantum_vulnerable`**: Classically secure asymmetric cryptography vulnerable to Shor's algorithm (`nistQuantumSecurityLevel: 0` — `RSA >= 2048`, `ECDSA`, `ECDH`, `DH`, `Ed25519`, `Ed448`, `X25519`, `X448`, `TLS 1.2`/`1.3`). *(Note: `broken` and `weak` asymmetric/deprecated algorithms also carry `nistQuantumSecurityLevel: 0`.)*
  - **`quantum_safe`**: Symmetric/AEAD/hash/XOF/KDF primitives and NIST PQC standards (`AES-*-GCM`/`CTR`, `ChaCha20-Poly1305`, `SHA-256`/`512`, `SHAKE128`/`256`, `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA-*`).
  - **`unknown`**: Any normalized identifier not present in `algorithms.yaml`.
- **X.509 Certificates** (`classify_certificate` in `src/cbom_scanner/catalog.py`):
  - **`broken`**: Certificate signature uses `MD2`, `MD4`, `MD5`, or `SHA-1`; RSA/DSA public key is `< 2048` bits; or EC curve is `< 224` bits.
  - **`weak`**: Expired or not-yet-valid certificates using otherwise acceptable classical keys.
  - **`quantum_vulnerable`**: Valid certificates using `RSA` (`>= 2048`), `EC`, `DSA`, `Ed25519`, or `Ed448`.
  - **`unknown`**: Any other unrecognized public key type.

## Built-in Policies

Policies can be passed to `cbom-scanner scan --policy <name|path>` or `cbom-scanner check <cbom.json> --policy <name|path>` (any `fail` violation exits with code `2` for CI gating):

| Policy Preset | Fails On (`severity: fail`) | Warns On (`severity: warn`) | Use Case |
| --- | --- | --- | --- |
| **`baseline`** ([baseline.yaml](src/cbom_scanner/rules/policies/baseline.yaml)) | `broken` (`no-broken-crypto`) | `weak` (`warn-weak-crypto`) | Default hygiene gate — blocks broken crypto (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `ECB`, `RSA < 2048`, `SSL 2.0`/`3.0`, `TLS 1.0`/`1.1`) |
| **`strict`** ([strict.yaml](src/cbom_scanner/rules/policies/strict.yaml)) | `broken`, `weak` (`no-broken-crypto`, `no-weak-crypto`) | `< 128` classical bits on symmetric/hash/KDF primitives (`min-128-bit-security`), `quantum_vulnerable` (`warn-quantum-vulnerable`) | Strict classical security + PQC migration visibility |
| **`pqc-ready`** ([pqc-ready.yaml](src/cbom_scanner/rules/policies/pqc-ready.yaml)) | `broken`, `weak`, `quantum_vulnerable` (`require-pqc-safe`) | — | Post-quantum compliance gate — fails if any quantum-vulnerable asymmetric algorithm (`RSA`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, classical certs/TLS) is present |

You can also enforce ad-hoc thresholds with `--fail-on <broken|weak|quantum_vulnerable|quantum_safe|unknown>` or pass a custom YAML policy file path to `--policy`.
