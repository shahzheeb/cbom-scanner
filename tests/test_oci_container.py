"""Tests for OCI/Docker container tarball scanner, whiteouts, security & CLI export."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from cbom_scanner.orchestrator import ScanOrchestrator
from cbom_scanner.scanners.oci_container import OCIContainerScanner, is_container_tarball


def _add_bytes_to_tar(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _make_layer_tar(files: dict[str, bytes], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            _add_bytes_to_tar(tf, name, data)
        for link_name, target in (symlinks or {}).items():
            sinfo = tarfile.TarInfo(name=link_name)
            sinfo.type = tarfile.SYMTYPE
            sinfo.linkname = target
            tf.addfile(sinfo)
    return buf.getvalue()


def test_docker_blobs_layout_whiteouts_and_traversal_defense(tmp_path: Path) -> None:
    digest1 = "sha256:" + ("a" * 64)
    digest2 = "sha256:" + ("b" * 64)

    layer1 = _make_layer_tar(
        {
            "./root_legacy.py": b"import hashlib\nhashlib.md5(b'old')\n",
            "olddir/bad.py": b"import hashlib\nhashlib.sha1(b'olddir')\n",
            "opqdir/stale.py": b"import hashlib\nhashlib.md5(b'opq')\n",
            "app/config.py": b"import hashlib\nhashlib.md5(b'v1')\n",
            "app/keep.py": b"import hashlib\nhashlib.sha256(b'ok')\n",
        }
    )
    # Layer 2 has root-level whiteout, dir whiteout, opaque dir whiteout AFTER new file,
    # overwrites app/config.py, and attempts traversal + symlink escape
    layer2 = _make_layer_tar(
        {
            ".wh.root_legacy.py": b"",
            ".wh.olddir": b"",
            "opqdir/fresh.py": b"import hashlib\nhashlib.sha512(b'fresh')\n",
            "opqdir/.wh..wh..opq": b"",
            "app/config.py": b"import hashlib\nhashlib.sha256(b'v2')\n",
            "../../etc/evil.py": b"import hashlib\nhashlib.md5(b'escape')\n",
        },
        symlinks={"app/link_out": "/etc/passwd"},
    )

    tar_path = tmp_path / "modern-docker.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        # Put 35 dummy blobs before manifest.json to test streaming is_container_tarball
        for i in range(35):
            _add_bytes_to_tar(tf, f"blobs/sha256/{i:064x}", b"dummy")
        _add_bytes_to_tar(tf, f"blobs/sha256/{digest1.split(':')[1]}", layer1)
        _add_bytes_to_tar(tf, f"blobs/sha256/{digest2.split(':')[1]}", layer2)
        manifest = [
            {
                "RepoTags": ["demo/app:v2"],
                "Layers": [
                    f"blobs/sha256/{digest1.split(':')[1]}",
                    f"blobs/sha256/{digest2.split(':')[1]}",
                ],
            }
        ]
        _add_bytes_to_tar(tf, "manifest.json", json.dumps(manifest).encode("utf-8"))

    assert is_container_tarball(tar_path)
    orchestrator = ScanOrchestrator()
    result = orchestrator.scan(str(tar_path), excludes=["app/keep.py"])
    assert result.target_type == "oci_tarball"
    assert not result.errors

    by_id = {a.canonical_id: a for a in result.assets}
    assert "MD5" not in by_id
    assert "SHA-1" not in by_id
    assert "SHA-512" in by_id  # opqdir/fresh.py survives same-layer .wh..wh..opq
    assert "SHA-256" in by_id
    # Only app/config.py (layer2) remains since app/keep.py was excluded
    sha256_occs = by_id["SHA-256"].occurrences
    assert len(sha256_occs) == 1
    assert sha256_occs[0].layer_digest == digest2
    assert sha256_occs[0].location == "oci://demo/app:v2/app/config.py"


def test_oci_layout_multi_manifest_and_negative_tarballs(tmp_path: Path) -> None:
    layer_bytes = _make_layer_tar({"src/app.py": b"import hashlib\nhashlib.sha512(b'data')\n"})
    layer_digest = "sha256:" + ("1" * 64)
    att_digest = "sha256:" + ("3" * 64)
    img_digest = "sha256:" + ("2" * 64)

    att_manifest = json.dumps(
        {"schemaVersion": 2, "mediaType": "application/vnd.oci.empty.v1+json"}
    ).encode("utf-8")
    img_manifest = json.dumps({"layers": [{"digest": layer_digest}]}).encode("utf-8")
    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {"digest": att_digest},
                {
                    "digest": img_digest,
                    "annotations": {"org.opencontainers.image.ref.name": "oci-demo:1.0"},
                },
            ],
        }
    ).encode("utf-8")

    tar_path = tmp_path / "oci-image.tar"
    with tarfile.open(tar_path, "w") as tf:
        _add_bytes_to_tar(tf, "oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        _add_bytes_to_tar(tf, "index.json", index_bytes)
        _add_bytes_to_tar(tf, f"blobs/sha256/{att_digest.split(':')[1]}", att_manifest)
        _add_bytes_to_tar(tf, f"blobs/sha256/{img_digest.split(':')[1]}", img_manifest)
        _add_bytes_to_tar(tf, f"blobs/sha256/{layer_digest.split(':')[1]}", layer_bytes)

    orchestrator = ScanOrchestrator()
    result = orchestrator.scan(str(tar_path))
    assert not result.errors
    by_id = {a.canonical_id: a for a in result.assets}
    assert by_id["SHA-512"].occurrences[0].layer_digest == layer_digest
    assert by_id["SHA-512"].occurrences[0].location == "oci://oci-demo:1.0/src/app.py"

    plain_tar = tmp_path / "plain.tar"
    with tarfile.open(plain_tar, "w") as tf:
        _add_bytes_to_tar(tf, "hello.txt", b"world")
    assert not is_container_tarball(plain_tar)
    assert not is_container_tarball(tmp_path / "missing.tar")


def test_export_and_scan_image_ref_mocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample_layer = _make_layer_tar({"app.py": b"import hashlib\nhashlib.sha256(b'x')\n"})
    sample_tar = tmp_path / "src.tar"
    with tarfile.open(sample_tar, "w") as tf:
        _add_bytes_to_tar(tf, "blobs/sha256/" + ("a" * 64), sample_layer)
        _add_bytes_to_tar(
            tf,
            "manifest.json",
            json.dumps(
                [{"RepoTags": ["mock:latest"], "Layers": ["blobs/sha256/" + ("a" * 64)]}]
            ).encode("utf-8"),
        )

    scanner = OCIContainerScanner()

    # No CLI installed
    monkeypatch.setattr("shutil.which", lambda _name: None)
    with pytest.raises(RuntimeError, match="no docker, podman, or skopeo"):
        scanner.export_and_scan_image_ref("alpine:3.20", lambda _p, _c: [])

    # docker save fails, allow_pull=False -> RuntimeError without calling pull
    monkeypatch.setattr(
        "shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None
    )
    calls: list[list[str]] = []

    def _fake_run_no_pull(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "not found")

    monkeypatch.setattr("subprocess.run", _fake_run_no_pull)
    with pytest.raises(RuntimeError, match="Failed to export image"):
        scanner.export_and_scan_image_ref("alpine:3.20", lambda _p, _c: [], allow_pull=False)
    assert len(calls) == 1 and calls[0][1] == "save"

    # docker save fails -> docker pull -> docker save succeeds
    calls.clear()

    def _fake_run_pull(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[1] == "save" and len(calls) == 1:
            return subprocess.CompletedProcess(cmd, 1, "", "missing")
        if cmd[1] == "pull":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[1] == "save":
            Path(cmd[3]).write_bytes(sample_tar.read_bytes())
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr("subprocess.run", _fake_run_pull)
    orch = ScanOrchestrator()
    findings = scanner.export_and_scan_image_ref("alpine:3.20", orch.scan_file, allow_pull=True)
    assert [c[1] for c in calls] == ["save", "pull", "save"]
    assert any(f.algorithm_hint == "SHA-256" for f in findings)

    # skopeo fallback honoring allow_pull=False
    monkeypatch.setattr(
        "shutil.which", lambda name: "/usr/bin/skopeo" if name == "skopeo" else None
    )
    sk_calls: list[list[str]] = []

    def _fake_skopeo(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        sk_calls.append(cmd)
        dest = cmd[3].split("oci-archive:", 1)[1]
        Path(dest).write_bytes(sample_tar.read_bytes())
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("subprocess.run", _fake_skopeo)
    scanner.export_and_scan_image_ref("alpine:3.20", orch.scan_file, allow_pull=False)
    assert sk_calls[0][2] == "containers-storage:alpine:3.20"
