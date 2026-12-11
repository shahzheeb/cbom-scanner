"""OCI / Docker container tarball and daemon image scanner."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path

from cbom_scanner.models import RawFinding
from cbom_scanner.scanners.base import ScanContext

_TAR_SUFFIXES: tuple[str, ...] = (".tar", ".tar.gz", ".tgz")


def is_container_tarball(path: Path) -> bool:
    """Return True if path looks like a Docker/OCI archive tarball."""
    name_lower = path.name.lower()
    if not path.is_file() or not name_lower.endswith(_TAR_SUFFIXES):
        return False
    try:
        with tarfile.open(path, "r:*") as tf:
            names = {m.name.lstrip("./") for m in tf.getmembers()[:30]}
            return "manifest.json" in names or "oci-layout" in names or "index.json" in names
    except (tarfile.TarError, OSError):
        return False


def _safe_join(root: Path, rel_member: str) -> Path | None:
    clean = rel_member.lstrip("./")
    if not clean:
        return root
    dest = (root / clean).resolve()
    root_resolved = root.resolve()
    if dest != root_resolved and root_resolved not in dest.parents:
        return None
    return dest


def _extract_layer_with_whiteouts(layer_tar: Path, root_fs: Path) -> list[Path]:
    """Extract a single OCI/Docker layer tarball safely, honoring whiteout files."""
    touched_files: list[Path] = []
    with tarfile.open(layer_tar, "r:*") as tf:
        for member in tf.getmembers():
            rel = member.name.lstrip("./")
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
                # Skip symlinks/hardlinks to avoid host escape
                continue
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src_fh = tf.extractfile(member)
                if src_fh is None:
                    continue
                with src_fh, target.open("wb") as out_fh:
                    shutil.copyfileobj(src_fh, out_fh)
                touched_files.append(target)
    return touched_files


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
                    digest = str(layer_rel).split("/")[0]
                    layers.append((digest, lp))
            return image_name, layers

    index_path = unpack_dir / "index.json"
    if index_path.is_file():
        index_data = json.loads(index_path.read_text(encoding="utf-8"))
        manifests = index_data.get("manifests", [])
        if manifests:
            m_digest = str(manifests[0]["digest"]).replace(":", "/")
            m_path = unpack_dir / "blobs" / m_digest
            if m_path.is_file():
                m_json = json.loads(m_path.read_text(encoding="utf-8"))
                layers = []
                for layer_desc in m_json.get("layers", []):
                    d = str(layer_desc["digest"])
                    lp = unpack_dir / "blobs" / d.replace(":", "/")
                    if lp.is_file():
                        layers.append((d, lp))
                ref_name = (
                    manifests[0]
                    .get("annotations", {})
                    .get("org.opencontainers.image.ref.name", "oci-archive")
                )
                return ref_name, layers

    raise ValueError("Archive is neither a Docker save manifest nor an OCI image layout.")


class OCIContainerScanner:
    """Extracts and scans OCI/Docker tarballs or local/remote container images."""

    def scan_tarball(
        self,
        tar_path: Path,
        scan_file_cb: Callable[[Path, ScanContext], list[RawFinding]],
    ) -> list[RawFinding]:
        """Unpack an OCI/Docker tarball and invoke scan_file_cb on extracted layer files."""
        with tempfile.TemporaryDirectory(prefix="cbom_oci_") as tmp:
            tmp_path = Path(tmp)
            archive_dir = tmp_path / "archive"
            rootfs_dir = tmp_path / "rootfs"
            archive_dir.mkdir()
            rootfs_dir.mkdir()

            with tarfile.open(tar_path, "r:*") as tf:
                for member in tf.getmembers():
                    dest = _safe_join(archive_dir, member.name)
                    if dest is None or member.issym() or member.islnk():
                        continue
                    if member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    elif member.isfile():
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        src = tf.extractfile(member)
                        if src:
                            with src, dest.open("wb") as dst:
                                shutil.copyfileobj(src, dst)

            image_name, layers = _resolve_layers_docker_or_oci(archive_dir)
            findings: list[RawFinding] = []
            # Track which layer last wrote each file so deleted/overwritten files aren't duplicated
            file_layer_map: dict[Path, str] = {}
            for layer_digest, layer_tar in layers:
                if layer_tar.suffix == ".tar" or tarfile.is_tarfile(layer_tar):
                    touched = _extract_layer_with_whiteouts(layer_tar, rootfs_dir)
                    for fpath in touched:
                        file_layer_map[fpath] = layer_digest

            for fpath, layer_digest in sorted(file_layer_map.items()):
                if not fpath.is_file():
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
                    check=False,
                )
                if proc.returncode != 0 and allow_pull:
                    pull_proc = subprocess.run(
                        [docker_bin, "pull", image_ref],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if pull_proc.returncode == 0:
                        proc = subprocess.run(
                            [docker_bin, "save", "-o", str(tar_path), image_ref],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                if proc.returncode == 0 and tar_path.is_file():
                    return self.scan_tarball(tar_path, scan_file_cb)
                bin_name = os.path.basename(docker_bin)
                raise RuntimeError(
                    f"Failed to export image '{image_ref}' via {bin_name}: {proc.stderr.strip()}"
                )

            if skopeo_bin:
                src_ref = image_ref if "://" in image_ref else f"docker://{image_ref}"
                proc = subprocess.run(
                    [skopeo_bin, "copy", src_ref, f"oci-archive:{tar_path}"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode == 0 and tar_path.is_file():
                    return self.scan_tarball(tar_path, scan_file_cb)
                raise RuntimeError(
                    f"Failed to export image '{image_ref}' via skopeo: {proc.stderr.strip()}"
                )

            raise RuntimeError(
                f"Cannot scan image reference '{image_ref}': no docker, podman, or skopeo CLI "
                "found. Export the image as a .tar archive and pass the tarball path instead."
            )
