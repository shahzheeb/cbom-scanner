"""OCI / Docker container tarball and daemon image scanner."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path

from cbom_scanner.models import RawFinding
from cbom_scanner.scanners.base import ScanContext

_TAR_SUFFIXES: tuple[str, ...] = (".tar", ".tar.gz", ".tgz")
_DIGEST_RE = re.compile(r"^[a-z0-9_+.-]+:[0-9a-fA-F]+$")
DEFAULT_MAX_EXTRACT_BYTES = 1024 * 1024 * 1024  # 1 GiB
DEFAULT_SUBPROCESS_TIMEOUT = 300


def _strip_tar_prefix(name: str) -> str:
    clean = name.strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean.lstrip("/")


def is_container_tarball(path: Path) -> bool:
    """Return True if path looks like a Docker/OCI archive tarball."""
    name_lower = path.name.lower()
    if not path.is_file() or not name_lower.endswith(_TAR_SUFFIXES):
        return False
    try:
        with tarfile.open(path, "r:*") as tf:
            for idx, member in enumerate(tf):
                clean = _strip_tar_prefix(member.name)
                if clean in ("manifest.json", "oci-layout", "index.json"):
                    return True
                if idx >= 5000:
                    break
        return False
    except (tarfile.TarError, OSError):
        return False


def _safe_join(root: Path, rel_member: str) -> Path | None:
    clean = _strip_tar_prefix(rel_member)
    if not clean:
        return root
    dest = (root / clean).resolve()
    root_resolved = root.resolve()
    if dest != root_resolved and root_resolved not in dest.parents:
        return None
    return dest


def _extract_layer_with_whiteouts(
    layer_tar: Path,
    root_fs: Path,
    max_extract_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
    extracted_total: list[int] | None = None,
) -> list[Path]:
    """Extract a single OCI/Docker layer tarball safely, honoring whiteout files."""
    if extracted_total is None:
        extracted_total = [0]
    touched_files: list[Path] = []
    with tarfile.open(layer_tar, "r:*") as tf:
        members = tf.getmembers()

        # Pass 1: apply all whiteouts before extracting regular files in this layer
        regular_members: list[tuple[tarfile.TarInfo, Path]] = []
        for member in members:
            rel = _strip_tar_prefix(member.name)
            if not rel:
                continue
            target = _safe_join(root_fs, rel)
            if target is None:
                continue

            base_name = target.name
            if base_name == ".wh..wh..opq":
                if target.parent.is_dir():
                    for child in target.parent.iterdir():
                        if child.is_dir():
                            shutil.rmtree(child, ignore_errors=True)
                        else:
                            child.unlink(missing_ok=True)
                continue
            if base_name.startswith(".wh."):
                victim = target.parent / base_name[4:]
                if victim.is_dir():
                    shutil.rmtree(victim, ignore_errors=True)
                else:
                    victim.unlink(missing_ok=True)
                continue

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.issym() or member.islnk():
                continue
            elif member.isfile():
                regular_members.append((member, target))

        # Pass 2: extract regular files
        for member, target in regular_members:
            if extracted_total[0] + member.size > max_extract_bytes:
                raise RuntimeError("Container layer extraction exceeded maximum size limit.")
            target.parent.mkdir(parents=True, exist_ok=True)
            src_fh = tf.extractfile(member)
            if src_fh is None:
                continue
            with src_fh, target.open("wb") as out_fh:
                shutil.copyfileobj(src_fh, out_fh)
            extracted_total[0] += member.size
            touched_files.append(target)

    return touched_files


def _digest_to_blob_path(blobs_dir: Path, digest: str) -> Path | None:
    if not _DIGEST_RE.match(digest):
        return None
    alg, hex_part = digest.split(":", 1)
    return _safe_join(blobs_dir, f"{alg}/{hex_part}")


def _extract_docker_layer_digest(layer_rel: str) -> str:
    clean = _strip_tar_prefix(layer_rel)
    parts = Path(clean).parts
    if len(parts) >= 3 and parts[0] == "blobs":
        return f"{parts[1]}:{parts[2]}"
    return parts[0] if parts else clean


def _resolve_layers_docker_or_oci(unpack_dir: Path) -> tuple[str, list[tuple[str, Path]]]:
    """Return (image_name, [(layer_digest, layer_tar_path), ...])."""
    manifest_path = unpack_dir / "manifest.json"
    if manifest_path.is_file():
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, list) and data:
            entry = data[0]
            repo_tags = entry.get("RepoTags") or []
            image_name = str(repo_tags[0]) if repo_tags else "docker-archive"
            layers: list[tuple[str, Path]] = []
            for layer_rel in entry.get("Layers", []):
                lp = _safe_join(unpack_dir, str(layer_rel))
                if lp and lp.is_file():
                    digest = _extract_docker_layer_digest(str(layer_rel))
                    layers.append((digest, lp))
            return image_name, layers

    index_path = unpack_dir / "index.json"
    if index_path.is_file():
        index_data = json.loads(index_path.read_text(encoding="utf-8"))
        manifests = index_data.get("manifests", [])
        blobs_dir = unpack_dir / "blobs"
        # Prefer manifests that actually contain image layers (skipping attestations/indexes)
        for m_entry in manifests:
            m_digest = str(m_entry.get("digest", ""))
            m_path = _digest_to_blob_path(blobs_dir, m_digest)
            if m_path is None or not m_path.is_file():
                continue
            m_json = json.loads(m_path.read_text(encoding="utf-8"))
            raw_layers = m_json.get("layers")
            if not isinstance(raw_layers, list) or not raw_layers:
                continue
            layers = []
            for layer_desc in raw_layers:
                d = str(layer_desc.get("digest", ""))
                lp = _digest_to_blob_path(blobs_dir, d)
                if lp is not None and lp.is_file():
                    layers.append((d, lp))
            ref_name = (
                m_entry.get("annotations", {}).get("org.opencontainers.image.ref.name")
                or "oci-archive"
            )
            return str(ref_name), layers

    raise ValueError("Archive is neither a Docker save manifest nor an OCI image layout.")


class OCIContainerScanner:
    """Extracts and scans OCI/Docker tarballs or local/remote container images."""

    def __init__(
        self,
        max_extract_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
        subprocess_timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
    ) -> None:
        self._max_extract_bytes = max_extract_bytes
        self._subprocess_timeout = subprocess_timeout

    def scan_tarball(
        self,
        tar_path: Path,
        scan_file_cb: Callable[[Path, ScanContext], list[RawFinding]],
        exclude_cb: Callable[[str], bool] | None = None,
    ) -> list[RawFinding]:
        """Unpack an OCI/Docker tarball and invoke scan_file_cb on extracted layer files."""
        with tempfile.TemporaryDirectory(prefix="cbom_oci_") as tmp:
            tmp_path = Path(tmp)
            archive_dir = (tmp_path / "archive").resolve()
            rootfs_dir = (tmp_path / "rootfs").resolve()
            archive_dir.mkdir()
            rootfs_dir.mkdir()

            extracted_total = [0]
            with tarfile.open(tar_path, "r:*") as tf:
                for member in tf.getmembers():
                    dest = _safe_join(archive_dir, member.name)
                    if dest is None or member.issym() or member.islnk():
                        continue
                    if member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    elif member.isfile():
                        if extracted_total[0] + member.size > self._max_extract_bytes:
                            raise RuntimeError("Container archive exceeded maximum size limit.")
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        src = tf.extractfile(member)
                        if src:
                            with src, dest.open("wb") as dst:
                                shutil.copyfileobj(src, dst)
                            extracted_total[0] += member.size

            image_name, layers = _resolve_layers_docker_or_oci(archive_dir)
            findings: list[RawFinding] = []
            file_layer_map: dict[Path, str] = {}
            for layer_digest, layer_tar in layers:
                if layer_tar.suffix == ".tar" or tarfile.is_tarfile(layer_tar):
                    touched = _extract_layer_with_whiteouts(
                        layer_tar,
                        rootfs_dir,
                        max_extract_bytes=self._max_extract_bytes,
                        extracted_total=extracted_total,
                    )
                    for fpath in touched:
                        file_layer_map[fpath] = layer_digest

            for fpath, layer_digest in sorted(file_layer_map.items()):
                if not fpath.is_file():
                    continue
                if exclude_cb is not None:
                    try:
                        rel = fpath.resolve().relative_to(rootfs_dir).as_posix()
                    except ValueError:
                        rel = fpath.as_posix()
                    if exclude_cb(rel):
                        continue
                ctx = ScanContext(
                    root_dir=rootfs_dir,
                    layer_digest=layer_digest,
                    virtual_prefix=f"oci://{image_name}",
                )
                findings.extend(scan_file_cb(fpath, ctx))
            return findings

    def export_and_scan_image_ref(
        self,
        image_ref: str,
        scan_file_cb: Callable[[Path, ScanContext], list[RawFinding]],
        allow_pull: bool = True,
        exclude_cb: Callable[[str], bool] | None = None,
    ) -> list[RawFinding]:
        """Export an image via docker/podman/skopeo to a temporary tarball and scan it."""
        docker_bin = shutil.which("docker") or shutil.which("podman")
        skopeo_bin = shutil.which("skopeo")

        with tempfile.TemporaryDirectory(prefix="cbom_img_") as tmp:
            tar_path = Path(tmp) / "image.tar"
            if docker_bin:
                proc = subprocess.run(
                    [docker_bin, "save", "-o", str(tar_path), image_ref],
                    capture_output=True,
                    text=True,
                    timeout=self._subprocess_timeout,
                    check=False,
                )
                if proc.returncode != 0 and allow_pull:
                    pull_proc = subprocess.run(
                        [docker_bin, "pull", image_ref],
                        capture_output=True,
                        text=True,
                        timeout=self._subprocess_timeout,
                        check=False,
                    )
                    if pull_proc.returncode == 0:
                        proc = subprocess.run(
                            [docker_bin, "save", "-o", str(tar_path), image_ref],
                            capture_output=True,
                            text=True,
                            timeout=self._subprocess_timeout,
                            check=False,
                        )
                if proc.returncode == 0 and tar_path.is_file():
                    return self.scan_tarball(tar_path, scan_file_cb, exclude_cb=exclude_cb)
                bin_name = os.path.basename(docker_bin)
                raise RuntimeError(
                    f"Failed to export image '{image_ref}' via {bin_name}: {proc.stderr.strip()}"
                )

            if skopeo_bin:
                if "://" in image_ref:
                    src_ref = image_ref
                elif allow_pull:
                    src_ref = f"docker://{image_ref}"
                else:
                    src_ref = f"containers-storage:{image_ref}"
                proc = subprocess.run(
                    [skopeo_bin, "copy", src_ref, f"oci-archive:{tar_path}"],
                    capture_output=True,
                    text=True,
                    timeout=self._subprocess_timeout,
                    check=False,
                )
                if proc.returncode == 0 and tar_path.is_file():
                    return self.scan_tarball(tar_path, scan_file_cb, exclude_cb=exclude_cb)
                raise RuntimeError(
                    f"Failed to export image '{image_ref}' via skopeo: {proc.stderr.strip()}"
                )

            raise RuntimeError(
                f"Cannot scan image reference '{image_ref}': no docker, podman, or skopeo CLI "
                "found. Export the image as a .tar archive and pass the tarball path instead."
            )
