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
