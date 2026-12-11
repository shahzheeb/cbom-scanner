# cbom-scanner

Hybrid Cryptography Bill of Materials (CBOM) scanner producing **CycloneDX 1.6** CBOMs from source code, dependency manifests, compiled binaries (ELF/PE/Mach-O), X.509 certificates/TLS configs, and OCI/Docker container images.

## Features

- **Source AST + Constant Resolution** (`tree-sitter`): Python, JavaScript/TypeScript, Go, and Rust with intra-procedural variable/constant resolution and import alias tracking.
- **Dependency Manifests & Lockfiles**: `pyproject.toml`, `requirements*.txt`, `uv.lock`, `package.json`, `package-lock.json`, `go.mod`, `Cargo.toml`, `Cargo.lock`.
- **Compiled Binaries** (`lief`): ELF, PE, and Mach-O linked libraries, imported/exported symbols, ASN.1 DER OIDs, and stripped-binary cryptographic constants (AES S-box, SHA-256 `K` constants, ChaCha20 sigma, MD5 `T` constants).
- **X.509 Certificates & TLS Configs**: `.pem`/`.crt`/`.cer`/`.der` certificate parsing plus nginx/OpenSSL protocol & cipher directive extraction.
- **OCI / Docker Container Images**: Docker `manifest.json` and OCI `index.json` tarball layer unpacking with whiteout handling, plus `docker`/`podman`/`skopeo` image reference export.
- **PQC Enrichment & Policy Gating**: Classical security bits, NIST Quantum Security Levels (`0–5`), risk classification (`broken`, `weak`, `quantum_vulnerable`, `quantum_safe`), and built-in `baseline`, `strict`, `pqc-ready` or custom YAML policies.
- **Outputs**: CycloneDX 1.6 CBOM JSON (validated against bundled `bom-1.6.schema.json`), SARIF 2.1.0, Markdown report, and Rich CLI tables.

## Installation

```bash
uv sync --python 3.12
```

## Usage

```bash
# Scan a repository and emit CycloneDX 1.6 CBOM JSON
uv run cbom-scanner scan ./path/to/repo --output cbom.json

# Scan a binary or OCI/Docker tarball with Rich table output and strict policy check
uv run cbom-scanner scan ./image.tar --format table --policy strict

# Scan a local Docker image (already present in Docker/Podman/Rancher Desktop) without pulling
uv run cbom-scanner scan student-api:latest --no-pull --format table

# Scan a remote Docker/OCI image (pulls via docker/podman/skopeo if not cached locally)
uv run cbom-scanner scan nginx:alpine --format table
uv run cbom-scanner scan ghcr.io/org/app:v1.0.0 --output cbom.json

# Export SARIF for CI code scanning
uv run cbom-scanner scan ./path/to/repo --format sarif --output cbom.sarif

# Validate a CBOM against the bundled CycloneDX 1.6 JSON Schema
uv run cbom-scanner validate cbom.json

# Evaluate an existing CBOM against the pqc-ready policy
uv run cbom-scanner check cbom.json --policy pqc-ready

# Diff two CBOMs to track cryptographic & PQC migration progress
uv run cbom-scanner diff cbom_v1.json cbom_v2.json

# Inspect loaded detection rules and policy presets
uv run cbom-scanner rules list
uv run cbom-scanner rules policies
```

## Confidence & Risk Classification

### Confidence (`high`, `medium`, `low`)

Each scanner/rule assigns a confidence score per occurrence, and the aggregator assigns each deduplicated asset the **highest** confidence across its merged occurrences (`high > medium > low`):

| Evidence Source | Typical Confidence | Rationale |
| --- | --- | --- |
| **Source AST call sites** (`rules/source/*.yaml`) | `high` (`medium` for non-crypto PRNGs) | Direct cryptographic API invocation or resolved local constant; `Math.random`/`random.*` may be non-security use |
| **Dependency manifests** (`rules/dependencies/packages.yaml`) | `high` / `medium` / `low` | `high` for single-algorithm libraries (`bcrypt`, `ml-kem`); `medium`/`low` for multi-algorithm suites (`cryptography`, `ring`) |
| **Binary symbols & ASN.1 DER OIDs** (`rules/binary/signatures.yaml`) | `high` | Explicit imported/exported symbol (`EVP_aes_256_gcm`) or exact DER OID byte sequence |
| **Binary linked libs, byte constants & stripped strings** | `medium` (`low` for broad OS frameworks) | Linked library (`libcrypto`), S-box/round constant match, or embedded package string |
| **X.509 certificates & TLS configs** | `high` | Parsed certificate fields or explicit TLS protocol/cipher directives |

### Risk Level (`broken`, `weak`, `quantum_vulnerable`, `quantum_safe`, `unknown`)

- **Algorithms & Protocols** (defined in `src/cbom_scanner/rules/catalog/algorithms.yaml` and `src/cbom_scanner/catalog.py`):
  - **`broken`**: Cryptographically broken or disallowed (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `AES-*-ECB`, `RSA < 2048`, `PRNG-NON-CRYPTO`, `TLS 1.0`/`1.1`).
  - **`weak`**: Legacy or unauthenticated constructions (`AES-*-CBC`, `HMAC-SHA1`, `Blowfish`, `DSA`).
  - **`quantum_vulnerable`**: Classically strong asymmetric cryptography vulnerable to Shor's algorithm (`nistQuantumSecurityLevel: 0` — `RSA >= 2048`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, `TLS 1.2`/`1.3`).
  - **`quantum_safe`**: Symmetric/AEAD/hash/KDF primitives and NIST PQC standards (`AES-*-GCM`, `ChaCha20-Poly1305`, `SHA-256`/`512`, `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA-*`).
  - **`unknown`**: Any normalized identifier not yet present in `algorithms.yaml`.
- **X.509 Certificates** (`classify_certificate` in `src/cbom_scanner/catalog.py`):
  - **`broken`**: Certificate signature uses `MD5` or `SHA-1`, or RSA public key is `< 2048` bits.
  - **`quantum_vulnerable`**: Public key uses `RSA` (`>= 2048`), `EC`, `DSA`, `Ed25519`, or `Ed448`.
  - **`unknown`**: Any other unrecognized public key type.

## Built-in Policies

Policies can be passed to `cbom-scanner scan --policy <name|path>` or `cbom-scanner check <cbom.json> --policy <name|path>` (any `fail` violation exits with code `2` for CI gating):

| Policy Preset | Fails On (`severity: fail`) | Warns On (`severity: warn`) | Use Case |
| --- | --- | --- | --- |
| **`baseline`** ([baseline.yaml](src/cbom_scanner/rules/policies/baseline.yaml)) | `broken` (`no-broken-crypto`) | `weak` (`warn-weak-crypto`) | Default hygiene gate — blocks broken crypto (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `ECB`, `RSA < 2048`, `TLS 1.0`/`1.1`) |
| **`strict`** ([strict.yaml](src/cbom_scanner/rules/policies/strict.yaml)) | `broken`, `weak` (`no-broken-crypto`, `no-weak-crypto`) | `< 128` classical bits (`min-128-bit-security`), `quantum_vulnerable` (`warn-quantum-vulnerable`) | Strict classical security + PQC migration visibility |
| **`pqc-ready`** ([pqc-ready.yaml](src/cbom_scanner/rules/policies/pqc-ready.yaml)) | `broken`, `weak`, `quantum_vulnerable` (`require-pqc-safe`) | — | Post-quantum compliance gate — fails if any quantum-vulnerable asymmetric algorithm (`RSA`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, classical certs/TLS) is present |

You can also enforce ad-hoc thresholds with `--fail-on <broken|weak|quantum_vulnerable|...>` or pass a custom YAML policy file path to `--policy`.
