"""ELF, PE, and Mach-O binary cryptographic scanner using LIEF + stripped-binary signatures."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import lief

from cbom_scanner.models import AssetType, Confidence, Occurrence, RawFinding, SourceKind
from cbom_scanner.rules_loader import RuleBundle
from cbom_scanner.scanners.base import ScanContext

_BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",  # ELF
    b"MZ",  # PE / DOS
    b"\xfe\xed\xfa\xce",  # Mach-O 32 BE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 LE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
    b"\xca\xfe\xba\xbe",  # Mach-O Universal / Fat (also Java class, LIEF distinguishes)
    b"\xbe\xba\xfe\xca",
)

_BINARY_EXTS: frozenset[str] = frozenset(
    {".so", ".dylib", ".dll", ".exe", ".bin", ".out", ".o", ".node"}
)


def _is_candidate_binary(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size < 64:
            return False
        with path.open("rb") as fh:
            head = fh.read(4)
        return head.startswith(_BINARY_MAGICS)
    except OSError:
        return False


def _iter_macho_binaries(parsed: object) -> Iterable[lief.Binary]:
    if isinstance(parsed, lief.MachO.FatBinary):
        yield from parsed
    elif isinstance(parsed, lief.Binary):
        yield parsed


def _collect_libraries(binary: lief.Binary) -> list[str]:
    libs: list[str] = []
    if isinstance(binary, lief.ELF.Binary):
        libs.extend(str(lib) for lib in binary.libraries)
    elif isinstance(binary, lief.PE.Binary):
        libs.extend(str(imp.name) for imp in binary.imports if imp.name)
    elif isinstance(binary, lief.MachO.Binary):
        libs.extend(str(lib.name) for lib in binary.libraries if lib.name)
    return libs


def _collect_symbols(binary: lief.Binary) -> list[str]:
    syms: list[str] = []
    try:
        for fn in binary.imported_functions:
            name = getattr(fn, "name", None) or str(fn)
            if name:
                syms.append(name)
    except Exception:
        pass
    try:
        for sym in binary.symbols:
            name = getattr(sym, "name", None)
            if name:
                syms.append(str(name))
    except Exception:
        pass
    return syms


def _collect_ro_sections(binary: lief.Binary) -> list[tuple[int, bytes]]:
    chunks: list[tuple[int, bytes]] = []
    try:
        for sec in binary.sections:
            name = (getattr(sec, "name", "") or "").lower()
            if any(k in name for k in ("rodata", "rdata", "const", "cstring", "data", "gopclntab")):
                raw = bytes(sec.content)
                if raw:
                    offset = int(getattr(sec, "offset", 0) or 0)
                    chunks.append((offset, raw))
    except Exception:
        pass
    return chunks


class BinaryLIEFScanner:
    """Inspects native ELF, PE, and Mach-O binaries via LIEF and byte signatures."""

    def __init__(self, rules: RuleBundle) -> None:
        self._rules = rules
        self._oid_bytes: list[tuple[str, str, bytes]] = []
        for oid_rule in rules.binary_signatures.oids:
            try:
                self._oid_bytes.append(
                    (oid_rule.oid, oid_rule.algorithm, bytes.fromhex(oid_rule.der_hex))
                )
            except ValueError:
                continue

        self._const_bytes: list[tuple[str, str, bytes, Confidence]] = []
        for c_rule in rules.binary_signatures.byte_constants:
            try:
                self._const_bytes.append(
                    (c_rule.id, c_rule.algorithm, bytes.fromhex(c_rule.hex), c_rule.confidence)
                )
            except ValueError:
                continue

    def supports_file(self, path: Path) -> bool:
        """Return True if file has native binary magic bytes or known binary extension."""
        if path.suffix.lower() in _BINARY_EXTS or not path.suffix:
            return _is_candidate_binary(path)
        return _is_candidate_binary(path)

    def scan_file(self, path: Path, context: ScanContext | None = None) -> list[RawFinding]:
        """Parse binary with LIEF and extract libraries, symbols, OIDs, and byte constants."""
        if not _is_candidate_binary(path):
            return []

        lief.logging.disable()
        try:
            parsed = lief.parse(str(path))
        except Exception:
            return []
        if parsed is None:
            return []

        loc = context.format_location(path) if context else path.as_posix()
        layer_digest = context.layer_digest if context else None
        findings: list[RawFinding] = []
        sigs = self._rules.binary_signatures

        seen_libs: set[str] = set()
        seen_syms: set[tuple[str, str]] = set()
        section_blobs: list[tuple[int, bytes]] = []

        for binary in _iter_macho_binaries(parsed):
            for lib in _collect_libraries(binary):
                if lib in seen_libs:
                    continue
                seen_libs.add(lib)
                lib_lower = lib.lower()
                for lib_rule in sigs.libraries:
                    if lib_rule.match.lower() in lib_lower:
                        for alg in lib_rule.algorithms:
                            findings.append(
                                RawFinding(
                                    algorithm_hint=alg,
                                    asset_type=AssetType.ALGORITHM,
                                    occurrence=Occurrence(
                                        location=loc,
                                        symbol=lib,
                                        layer_digest=layer_digest,
                                        source_kind=SourceKind.BINARY_LIBRARY,
                                        confidence=lib_rule.confidence,
                                        rule_id=f"bin-lib-{lib_rule.match.lower()}",
                                    ),
                                )
                            )

            for sym in _collect_symbols(binary):
                for sym_rule in sigs.symbols:
                    if sym_rule.pattern in sym:
                        key = (sym_rule.algorithm, sym_rule.pattern)
                        if key in seen_syms:
                            continue
                        seen_syms.add(key)
                        findings.append(
                            RawFinding(
                                algorithm_hint=sym_rule.algorithm,
                                asset_type=AssetType.ALGORITHM,
                                occurrence=Occurrence(
                                    location=loc,
                                    symbol=sym.lstrip("_"),
                                    layer_digest=layer_digest,
                                    source_kind=SourceKind.BINARY_SYMBOL,
                                    confidence=sym_rule.confidence,
                                    rule_id=f"bin-sym-{sym_rule.pattern}",
                                ),
                            )
                        )

            section_blobs.extend(_collect_ro_sections(binary))

        # Fallback to full file bytes if section extraction yielded nothing
        if not section_blobs:
            try:
                raw_bytes = path.read_bytes()
                section_blobs = [(0, raw_bytes)]
            except OSError:
                section_blobs = []

        # Stripped-binary scan: ASN.1 DER OIDs, crypto constants, and embedded symbol strings
        seen_oids: set[str] = set()
        seen_consts: set[str] = set()
        seen_embedded_syms: set[str] = set()

        for base_offset, blob in section_blobs:
            for oid_str, alg, needle in self._oid_bytes:
                if oid_str in seen_oids:
                    continue
                pos = blob.find(needle)
                if pos != -1:
                    seen_oids.add(oid_str)
                    findings.append(
                        RawFinding(
                            algorithm_hint=alg,
                            asset_type=AssetType.ALGORITHM,
                            oid=oid_str,
                            occurrence=Occurrence(
                                location=loc,
                                offset=base_offset + pos,
                                symbol=f"OID:{oid_str}",
                                layer_digest=layer_digest,
                                source_kind=SourceKind.BINARY_OID,
                                confidence=Confidence.HIGH,
                                rule_id=f"bin-oid-{oid_str}",
                            ),
                        )
                    )

            for const_id, alg, needle, conf in self._const_bytes:
                if const_id in seen_consts:
                    continue
                pos = blob.find(needle)
                if pos != -1:
                    seen_consts.add(const_id)
                    findings.append(
                        RawFinding(
                            algorithm_hint=alg,
                            asset_type=AssetType.ALGORITHM,
                            occurrence=Occurrence(
                                location=loc,
                                offset=base_offset + pos,
                                symbol=f"CONST:{const_id}",
                                layer_digest=layer_digest,
                                source_kind=SourceKind.BINARY_CONSTANT,
                                confidence=conf,
                                rule_id=f"bin-const-{const_id}",
                            ),
                        )
                    )

            # Embedded package/symbol string fallback (especially useful for stripped Go/Rust)
            for sym_rule in sigs.symbols:
                if sym_rule.pattern in seen_embedded_syms:
                    continue
                if any(k[0] == sym_rule.algorithm and k[1] == sym_rule.pattern for k in seen_syms):
                    continue
                if len(sym_rule.pattern) < 6:
                    continue
                pos = blob.find(sym_rule.pattern.encode("ascii"))
                if pos != -1:
                    seen_embedded_syms.add(sym_rule.pattern)
                    findings.append(
                        RawFinding(
                            algorithm_hint=sym_rule.algorithm,
                            asset_type=AssetType.ALGORITHM,
                            occurrence=Occurrence(
                                location=loc,
                                offset=base_offset + pos,
                                symbol=sym_rule.pattern,
                                layer_digest=layer_digest,
                                source_kind=SourceKind.BINARY_SYMBOL,
                                confidence=Confidence.MEDIUM,
                                rule_id=f"bin-str-{sym_rule.pattern}",
                            ),
                        )
                    )

        return findings
