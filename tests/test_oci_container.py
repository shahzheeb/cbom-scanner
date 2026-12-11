"""Tests for OCI/Docker container tarball scanner including layer whiteouts."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

from cbom_scanner.orchestrator import ScanOrchestrator


def _add_bytes_to_tar(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _make_layer_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            _add_bytes_to_tar(tf, name, data)
    return buf.getvalue()


def test_docker_tarball_layers_and_whiteouts(tmp_path: Path) -> None:
    layer1 = _make_layer_tar(
        {
            "app/legacy.py": b"import hashlib\nhashlib.md5(b'old')\n",
            "app/keep.py": b"import hashlib\nhashlib.sha256(b'ok')\n",
        }
    )
    # Layer 2 deletes legacy.py via whiteout and adds ML-KEM usage
    layer2 = _make_layer_tar(
        {
            "app/.wh.legacy.py": b"",
            "app/pqc.py": b"import oqs\noqs.KeyEncapsulation('ML-KEM-768')\n",
        }
    )

    tar_path = tmp_path / "demo-image.tar"
    with tarfile.open(tar_path, "w") as tf:
        _add_bytes_to_tar(tf, "layer1/layer.tar", layer1)
        _add_bytes_to_tar(tf, "layer2/layer.tar", layer2)
        manifest = [
            {
                "RepoTags": ["demo/app:v1"],
                "Layers": ["layer1/layer.tar", "layer2/layer.tar"],
            }
        ]
        _add_bytes_to_tar(tf, "manifest.json", json.dumps(manifest).encode("utf-8"))

    orchestrator = ScanOrchestrator()
    result = orchestrator.scan(str(tar_path))
    assert result.target_type == "oci_tarball"
    assert not result.errors

    by_id = {a.canonical_id: a for a in result.assets}
    assert "MD5" not in by_id  # deleted by .wh.legacy.py
    assert "SHA-256" in by_id
    assert "ML-KEM-768" in by_id
    assert by_id["ML-KEM-768"].occurrences[0].layer_digest == "layer2"
    assert by_id["ML-KEM-768"].occurrences[0].location.startswith("oci://demo/app:v1/")


def test_oci_layout_tarball(tmp_path: Path) -> None:
    layer_bytes = _make_layer_tar({"src/app.py": b"import hashlib\nhashlib.sha512(b'data')\n"})
    layer_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    manifest_bytes = json.dumps({"layers": [{"digest": layer_digest}]}).encode("utf-8")
    manifest_digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "digest": manifest_digest,
                    "annotations": {"org.opencontainers.image.ref.name": "oci-demo:1.0"},
                }
            ],
        }
    ).encode("utf-8")

    tar_path = tmp_path / "oci-image.tar"
    with tarfile.open(tar_path, "w") as tf:
        _add_bytes_to_tar(tf, "oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        _add_bytes_to_tar(tf, "index.json", index_bytes)
        _add_bytes_to_tar(tf, f"blobs/sha256/{manifest_digest.split(':')[1]}", manifest_bytes)
        _add_bytes_to_tar(tf, f"blobs/sha256/{layer_digest.split(':')[1]}", layer_bytes)

    orchestrator = ScanOrchestrator()
    result = orchestrator.scan(str(tar_path))
    assert result.target_type == "oci_tarball"
    by_id = {a.canonical_id: a for a in result.assets}
    assert "SHA-512" in by_id
    assert by_id["SHA-512"].occurrences[0].layer_digest == layer_digest
