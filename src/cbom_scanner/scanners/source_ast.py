"""Tree-sitter AST source code scanner with intra-procedural constant resolution."""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

import tree_sitter
import tree_sitter_go
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_rust
import tree_sitter_typescript

from cbom_scanner.models import (
    AssetType,
    Confidence,
    Occurrence,
    RawFinding,
    SourceKind,
)
from cbom_scanner.rules_loader import RuleBundle, SourceRule
from cbom_scanner.scanners.base import ScanContext

DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
}

_LANG_TO_RULE_KEY: dict[str, str] = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "javascript",
    "tsx": "javascript",
    "go": "go",
    "rust": "rust",
}

_LANGUAGES: dict[str, tree_sitter.Language] = {
    "python": tree_sitter.Language(tree_sitter_python.language()),
    "javascript": tree_sitter.Language(tree_sitter_javascript.language()),
    "typescript": tree_sitter.Language(tree_sitter_typescript.language_typescript()),
    "tsx": tree_sitter.Language(tree_sitter_typescript.language_tsx()),
    "go": tree_sitter.Language(tree_sitter_go.language()),
    "rust": tree_sitter.Language(tree_sitter_rust.language()),
}

_SCOPE_NODES: frozenset[str] = frozenset(
    {
        "module",
        "program",
        "source_file",
        "function_definition",
        "function_declaration",
        "method_definition",
        "arrow_function",
        "function_item",
        "method_declaration",
        "func_literal",
    }
)

_RING_CONSTANT_PATTERNS: frozenset[str] = frozenset(
    {
        "AES_256_GCM",
        "AES_128_GCM",
        "CHACHA20_POLY1305",
        "SHA256",
        "SHA512",
        "ED25519",
        "X25519",
    }
)


def _node_text(node: tree_sitter.Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _strip_quotes(text: str) -> str:
    t = text.strip()
    if len(t) >= 2 and t[0] in ("'", '"', "`") and t[-1] == t[0]:
        return t[1:-1]
    return t


def _parse_int(text: str) -> int | None:
    cleaned = text.strip().replace("_", "")
    try:
        return int(cleaned, 0)
    except ValueError:
        return None


def _extract_literal(node: tree_sitter.Node, source: bytes) -> str | int | None:
    ntype = node.type
    text = _node_text(node, source)
    if ntype in ("string", "string_literal", "interpreted_string_literal", "raw_string_literal"):
        return _strip_quotes(text)
    if ntype == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
        return _strip_quotes(text)
    if ntype in ("integer", "integer_literal", "int_literal", "number"):
        return _parse_int(text)
    return None


def _resolve_value(
    node: tree_sitter.Node,
    source: bytes,
    env: dict[str, str | int | dict[str, Any]],
) -> str | int | dict[str, Any] | None:
    # Unwrap TypeScript `as const` / type assertions
    if (
        node.type
        in (
            "as_expression",
            "satisfies_expression",
            "type_assertion",
            "parenthesized_expression",
        )
        and node.named_children
    ):
        return _resolve_value(node.named_children[0], source, env)

    if node.type == "object":
        result: dict[str, Any] = {}
        for child in node.named_children:
            if child.type == "pair":
                key_node = child.child_by_field_name("key")
                val_node = child.child_by_field_name("value")
                if key_node and val_node:
                    k = _strip_quotes(_node_text(key_node, source))
                    v = _resolve_value(val_node, source, env)
                    if v is not None:
                        result[k] = v
        return result

    lit = _extract_literal(node, source)
    if lit is not None:
        return lit

    if node.type in ("identifier", "property_identifier"):
        name = _node_text(node, source)
        if name in env:
            return env[name]
    return None


def _extract_call_args(
    call_node: tree_sitter.Node,
    source: bytes,
    env: dict[str, str | int | dict[str, Any]],
) -> tuple[list[Any], dict[str, Any]]:
    pos_args: list[Any] = []
    kw_args: dict[str, Any] = {}
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return pos_args, kw_args

    for child in args_node.named_children:
        if child.type == "keyword_argument":
            name_node = child.child_by_field_name("name")
            val_node = child.child_by_field_name("value")
            if name_node and val_node:
                kw_args[_node_text(name_node, source)] = _resolve_value(val_node, source, env)
        else:
            pos_args.append(_resolve_value(child, source, env))
    return pos_args, kw_args


def _extract_python_mode(text: str) -> str | None:
    m = re.search(r"modes\.(GCM|CBC|ECB|CTR|CFB|OFB)\b", text)
    if m:
        return m.group(1).lower()
    m2 = re.search(r"AES\.MODE_(GCM|CBC|ECB|CTR|CFB|OFB)\b", text)
    if m2:
        return m2.group(1).lower()
    return None


def _extract_python_curve(text: str) -> str | None:
    m = re.search(r"\b(SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b", text)
    if m:
        return m.group(1)
    return None


class SourceASTScanner:
    """Parses Python, JS/TS, Go, and Rust files with Tree-sitter."""

    def __init__(
        self,
        rules: RuleBundle,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._rules = rules
        self._max_file_bytes = max_file_bytes
        self._thread_local = threading.local()

    def _get_parser(self, lang: str) -> tree_sitter.Parser | None:
        ts_lang = _LANGUAGES.get(lang)
        if ts_lang is None:
            return None
        parsers: dict[str, tree_sitter.Parser] | None = getattr(self._thread_local, "parsers", None)
        if parsers is None:
            parsers = {}
            self._thread_local.parsers = parsers
        parser = parsers.get(lang)
        if parser is None:
            parser = tree_sitter.Parser(ts_lang)
            parsers[lang] = parser
        return parser

    def supports_file(self, path: Path) -> bool:
        """Return True if the file extension is a supported source language."""
        return path.suffix.lower() in _EXT_TO_LANG

    def scan_file(self, path: Path, context: ScanContext | None = None) -> list[RawFinding]:
        """Scan a single source file and return RawFindings."""
        lang = _EXT_TO_LANG.get(path.suffix.lower())
        if lang is None:
            return []

        try:
            if path.stat().st_size > self._max_file_bytes:
                return []
            source = path.read_bytes()
        except OSError:
            return []

        if b"\x00" in source[:4096]:
            return []

        return self.scan_bytes(
            source,
            lang=lang,
            location=self._format_loc(path, context),
            context=context,
        )

    def _format_loc(self, path: Path, context: ScanContext | None) -> str:
        if context is not None:
            return context.format_location(path)
        return path.as_posix()

    def scan_bytes(
        self,
        source: bytes,
        lang: str,
        location: str,
        context: ScanContext | None = None,
    ) -> list[RawFinding]:
        """Parse source bytes for a given language and extract cryptographic findings."""
        parser = self._get_parser(lang)
        if parser is None:
            return []

        rule_key = _LANG_TO_RULE_KEY[lang]
        lang_rules = self._rules.source_rules.get(rule_key, [])
        if not lang_rules:
            return []

        tree = parser.parse(source)
        lines = source.decode("utf-8", errors="replace").splitlines()
        aliases = self._collect_import_aliases(tree.root_node, source, lang)
        findings: list[RawFinding] = []
        layer_digest = context.layer_digest if context else None

        self._walk_node(
            node=tree.root_node,
            parent=None,
            source=source,
            lines=lines,
            lang=lang,
            rules=lang_rules,
            aliases=aliases,
            env={},
            location=location,
            layer_digest=layer_digest,
            findings=findings,
        )
        return findings

    def _collect_import_aliases(
        self, root: tree_sitter.Node, source: bytes, lang: str
    ) -> dict[str, str]:
        """Collect module and symbol import aliases across Python, JS/TS, Go, and Rust."""
        aliases: dict[str, str] = {}
        stack = [root]
        while stack:
            node = stack.pop()
            if lang == "python":
                if (
                    node.type == "aliased_import"
                    and node.parent
                    and node.parent.type == "import_statement"
                ):
                    name_n = node.child_by_field_name("name")
                    alias_n = node.child_by_field_name("alias")
                    if name_n and alias_n:
                        aliases[_node_text(alias_n, source)] = _node_text(name_n, source)
                elif node.type == "import_from_statement":
                    mod_n = node.child_by_field_name("module_name")
                    if mod_n:
                        mod_name = _node_text(mod_n, source).rsplit(".", 1)[-1]
                        for child in node.children:
                            if child == mod_n:
                                continue
                            if child.type == "dotted_name":
                                sym = _node_text(child, source)
                                aliases[sym] = f"{mod_name}.{sym}"
                            elif child.type == "aliased_import":
                                n_node = child.child_by_field_name("name")
                                a_node = child.child_by_field_name("alias")
                                if n_node and a_node:
                                    aliases[_node_text(a_node, source)] = (
                                        f"{mod_name}.{_node_text(n_node, source)}"
                                    )
            elif lang == "go" and node.type == "import_spec":
                name_n = node.child_by_field_name("name")
                path_n = node.child_by_field_name("path")
                if path_n:
                    full_pkg = _strip_quotes(_node_text(path_n, source))
                    local_name = (
                        _node_text(name_n, source) if name_n else full_pkg.rsplit("/", 1)[-1]
                    )
                    if local_name not in (".", "_"):
                        aliases[local_name] = full_pkg
            elif lang in ("javascript", "typescript", "tsx") and node.type == "import_statement":
                src_n = node.child_by_field_name("source")
                mod_name = _strip_quotes(_node_text(src_n, source)) if src_n else ""
                if "crypto" in mod_name:
                    for sub in self._iter_descendants(node):
                        if sub.type == "namespace_import":
                            for ch in sub.named_children:
                                if ch.type == "identifier":
                                    aliases[_node_text(ch, source)] = "crypto"
                        elif sub.type == "import_specifier":
                            name_n = sub.child_by_field_name("name")
                            alias_n = sub.child_by_field_name("alias")
                            if name_n:
                                orig = _node_text(name_n, source)
                                local = _node_text(alias_n, source) if alias_n else orig
                                aliases[local] = f"crypto.{orig}"
            elif lang == "rust" and node.type == "use_as_clause":
                path_n = node.child_by_field_name("path")
                alias_n = node.child_by_field_name("alias")
                if path_n and alias_n:
                    aliases[_node_text(alias_n, source)] = _node_text(path_n, source)

            stack.extend(node.children)
        return aliases

    def _iter_descendants(self, root: tree_sitter.Node) -> list[tree_sitter.Node]:
        out: list[tree_sitter.Node] = []
        stack = list(root.children)
        while stack:
            n = stack.pop()
            out.append(n)
            stack.extend(n.children)
        return out

    def _update_env(
        self,
        node: tree_sitter.Node,
        source: bytes,
        env: dict[str, str | int | dict[str, Any]],
    ) -> None:
        """Record literal assignments into the current scope symbol table."""
        ntype = node.type
        if ntype == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right and left.type == "identifier":
                val = _resolve_value(right, source, env)
                if val is not None:
                    env[_node_text(left, source)] = val
        elif ntype == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n and val_n and name_n.type == "identifier":
                val = _resolve_value(val_n, source, env)
                if val is not None:
                    env[_node_text(name_n, source)] = val
        elif ntype in ("short_var_declaration", "var_spec", "const_spec"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left and right:
                lhs_name = _node_text(left, source).split(",")[0].strip()
                rhs_val_node = right.named_children[0] if right.named_children else right
                val = _resolve_value(rhs_val_node, source, env)
                if val is not None and lhs_name.isidentifier():
                    env[lhs_name] = val
        elif ntype in ("let_declaration", "const_item"):
            pat_n = node.child_by_field_name("pattern") or node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if pat_n and val_n and pat_n.type == "identifier":
                val = _resolve_value(val_n, source, env)
                if val is not None:
                    env[_node_text(pat_n, source)] = val

    def _walk_node(
        self,
        node: tree_sitter.Node,
        parent: tree_sitter.Node | None,
        source: bytes,
        lines: list[str],
        lang: str,
        rules: list[SourceRule],
        aliases: dict[str, str],
        env: dict[str, str | int | dict[str, Any]],
        location: str,
        layer_digest: str | None,
        findings: list[RawFinding],
    ) -> None:
        current_env = dict(env) if node.type in _SCOPE_NODES else env

        self._update_env(node, source, current_env)

        if node.type in ("call", "call_expression"):
            self._inspect_call(
                node=node,
                parent=parent,
                source=source,
                lines=lines,
                lang=lang,
                rules=rules,
                aliases=aliases,
                env=current_env,
                location=location,
                layer_digest=layer_digest,
                findings=findings,
            )
        elif lang == "rust" and node.type == "scoped_identifier":
            self._inspect_rust_constant(
                node=node,
                parent=parent,
                source=source,
                lines=lines,
                rules=rules,
                location=location,
                layer_digest=layer_digest,
                findings=findings,
            )

        for child in node.children:
            self._walk_node(
                node=child,
                parent=node,
                source=source,
                lines=lines,
                lang=lang,
                rules=rules,
                aliases=aliases,
                env=current_env,
                location=location,
                layer_digest=layer_digest,
                findings=findings,
            )

    def _normalize_callee(self, callee: str, aliases: dict[str, str], lang: str) -> str:
        if not aliases:
            return callee
        if callee in aliases:
            return aliases[callee]
        sep = "::" if lang == "rust" else "."
        parts = callee.split(sep)
        if parts[0] in aliases:
            mapped = aliases[parts[0]]
            if lang == "go":
                # Keep full Go import path for rules like math/rand.Read vs crypto/rand.Read
                return f"{mapped}.{'.'.join(parts[1:])}" if len(parts) > 1 else mapped
            parts[0] = mapped.rsplit(sep, 1)[-1]
            return sep.join(parts)
        return callee

    def _match_rule(self, callee: str, rules: list[SourceRule], lang: str) -> SourceRule | None:
        candidates = [callee]
        if lang == "go" and "/" in callee:
            # Allow matching either full path (math/rand.Read) or short pkg (sha256.Sum256)
            candidates.append(callee.rsplit("/", 1)[-1])

        for cand in candidates:
            for rule in rules:
                for pattern in rule.call_patterns:
                    if (
                        cand == pattern
                        or cand.endswith(f".{pattern}")
                        or cand.endswith(f"::{pattern}")
                    ):
                        return rule
        return None

    def _inspect_rust_constant(
        self,
        node: tree_sitter.Node,
        parent: tree_sitter.Node | None,
        source: bytes,
        lines: list[str],
        rules: list[SourceRule],
        location: str,
        layer_digest: str | None,
        findings: list[RawFinding],
    ) -> None:
        # Skip if this scoped_identifier is already the callee of a call_expression
        if parent is not None and parent.type == "call_expression":
            func_n = parent.child_by_field_name("function")
            if func_n == node:
                return
        text = _node_text(node, source).strip()
        tail = text.rsplit("::", 1)[-1]
        if tail not in _RING_CONSTANT_PATTERNS:
            return
        rule = self._match_rule(text, rules, "rust")
        if rule is None:
            return
        line_num = node.start_point[0] + 1
        col_num = node.start_point[1] + 1
        snippet = lines[line_num - 1].strip() if 1 <= line_num <= len(lines) else text
        alg = "AES-128-GCM" if "AES_128_GCM" in text else rule.algorithm
        findings.append(
            RawFinding(
                algorithm_hint=alg,
                asset_type=AssetType.ALGORITHM,
                occurrence=Occurrence(
                    location=location,
                    line=line_num,
                    column=col_num,
                    symbol=text,
                    layer_digest=layer_digest,
                    source_kind=SourceKind.SOURCE_AST,
                    confidence=rule.confidence,
                    snippet=snippet[:200],
                    rule_id=rule.id,
                ),
            )
        )

    def _inspect_call(
        self,
        node: tree_sitter.Node,
        parent: tree_sitter.Node | None,
        source: bytes,
        lines: list[str],
        lang: str,
        rules: list[SourceRule],
        aliases: dict[str, str],
        env: dict[str, str | int | dict[str, Any]],
        location: str,
        layer_digest: str | None,
        findings: list[RawFinding],
    ) -> None:
        func_node = node.child_by_field_name("function")
        if func_node is None:
            return

        raw_callee = _node_text(func_node, source).strip()
        callee = self._normalize_callee(raw_callee, aliases, lang)
        rule = self._match_rule(callee, rules, lang)
        if rule is None:
            return

        pos_args, kw_args = _extract_call_args(node, source, env)
        line_num = node.start_point[0] + 1
        col_num = node.start_point[1] + 1
        snippet = lines[line_num - 1].strip() if 1 <= line_num <= len(lines) else raw_callee

        algorithm_hint = rule.algorithm
        key_size: int | None = None
        mode: str | None = None
        curve: str | None = None

        if algorithm_hint == "DYNAMIC_FROM_ARG":
            arg_val: Any = None
            if rule.arg_name and rule.arg_name in kw_args:
                arg_val = kw_args[rule.arg_name]
            elif rule.arg_index is not None and rule.arg_index < len(pos_args):
                arg_val = pos_args[rule.arg_index]

            if isinstance(arg_val, dict):
                alg_name = arg_val.get("name")
                if isinstance(alg_name, str) and alg_name:
                    algorithm_hint = alg_name
                length_val = arg_val.get("length") or arg_val.get("modulusLength")
                if isinstance(length_val, int):
                    key_size = length_val
                curve_val = arg_val.get("namedCurve")
                if isinstance(curve_val, str) and curve_val:
                    curve = curve_val
            elif isinstance(arg_val, str) and arg_val:
                algorithm_hint = f"{rule.prefix}{arg_val}" if rule.prefix else arg_val
            elif rule.default_algorithm:
                algorithm_hint = rule.default_algorithm
            else:
                return
        elif rule.prefix and rule.arg_index is not None and rule.arg_index < len(pos_args):
            arg_val = pos_args[rule.arg_index]
            if isinstance(arg_val, str) and arg_val:
                algorithm_hint = f"{rule.prefix}{arg_val}"

        # Resolve key size from keyword/positional arg or options dict
        if rule.key_size_arg and rule.key_size_arg in kw_args:
            val = kw_args[rule.key_size_arg]
            if isinstance(val, int):
                key_size = val
        elif rule.key_size_pos is not None and rule.key_size_pos < len(pos_args):
            val = pos_args[rule.key_size_pos]
            if isinstance(val, int):
                key_size = val

        for arg in pos_args:
            if isinstance(arg, dict):
                if key_size is None and isinstance(arg.get("modulusLength"), int):
                    key_size = int(arg["modulusLength"])
                if curve is None and isinstance(arg.get("namedCurve"), str):
                    curve = str(arg["namedCurve"])

        if lang == "python":
            call_text = _node_text(node, source)
            if algorithm_hint == "AES":
                mode = _extract_python_mode(call_text)
                if mode is None and parent is not None:
                    # Check enclosing Cipher(...) call across multiple lines
                    anc: tree_sitter.Node | None = parent
                    while anc is not None and anc.type not in ("call", "module"):
                        anc = anc.parent
                    if anc is not None and anc.type == "call":
                        mode = _extract_python_mode(_node_text(anc, source))
            elif rule.id == "py-cryptography-ec-keygen":
                curve = _extract_python_curve(call_text)

        # Refine specific callees
        if "Aes128Gcm" in callee or "AES_128_GCM" in callee:
            algorithm_hint = "AES-128-GCM"
        elif "Aes256Gcm" in callee or "AES_256_GCM" in callee:
            algorithm_hint = "AES-256-GCM"
        elif "mlkem1024" in callee.lower() or "MlKem1024" in callee:
            algorithm_hint = "ML-KEM-1024"
        elif "sha256.New224" in callee:
            algorithm_hint = "SHA-224"
        elif "sha512.New384" in callee:
            algorithm_hint = "SHA-384"

        confidence = rule.confidence
        if algorithm_hint == "PRNG-NON-CRYPTO" and confidence == Confidence.HIGH:
            confidence = Confidence.MEDIUM

        findings.append(
            RawFinding(
                algorithm_hint=algorithm_hint,
                asset_type=AssetType.ALGORITHM,
                key_size=key_size,
                mode=mode,
                curve=curve,
                occurrence=Occurrence(
                    location=location,
                    line=line_num,
                    column=col_num,
                    symbol=raw_callee,
                    layer_digest=layer_digest,
                    source_kind=SourceKind.SOURCE_AST,
                    confidence=confidence,
                    snippet=snippet[:200],
                    rule_id=rule.id,
                ),
            )
        )
