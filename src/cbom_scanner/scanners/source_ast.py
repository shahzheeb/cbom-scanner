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
        "block",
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


def _extract_literal(node: tree_sitter.Node, source: bytes) -> str | int | dict[str, Any] | None:
    ntype = node.type
    text = _node_text(node, source)
    if ntype in ("string", "string_literal", "interpreted_string_literal", "raw_string_literal"):
        return _strip_quotes(text)
    if ntype in ("integer", "integer_literal", "int_literal", "number"):
        val = _parse_int(text)
        return val if val is not None else None
    if ntype == "object":
        result: dict[str, Any] = {}
        for child in node.named_children:
            if child.type == "pair":
                key_node = child.child_by_field_name("key")
                val_node = child.child_by_field_name("value")
                if key_node and val_node:
                    k = _strip_quotes(_node_text(key_node, source))
                    v = _extract_literal(val_node, source)
                    if v is not None:
                        result[k] = v
        return result
    return None


def _resolve_value(
    node: tree_sitter.Node,
    source: bytes,
    env: dict[str, str | int | dict[str, Any]],
) -> str | int | dict[str, Any] | None:
    lit = _extract_literal(node, source)
    if lit is not None:
        return lit
    if node.type in ("identifier", "property_identifier"):
        name = _node_text(node, source)
        if name in env:
            return env[name]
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


def _extract_python_mode(line_text: str) -> str | None:
    m = re.search(r"modes\.(GCM|CBC|ECB|CTR|CFB|OFB)\b", line_text)
    if m:
        return m.group(1).lower()
    m2 = re.search(r"AES\.MODE_(GCM|CBC|ECB|CTR|CFB|OFB)\b", line_text)
    if m2:
        return m2.group(1).lower()
    return None


class SourceASTScanner:
    """Parses Python, JS/TS, Go, and Rust files with Tree-sitter."""

    def __init__(self, rules: RuleBundle) -> None:
        self._rules = rules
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
            source = path.read_bytes()
        except OSError:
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
        """Collect simple module/package import aliases (e.g., `import hashlib as hl`)."""
        aliases: dict[str, str] = {}
        stack = [root]
        while stack:
            node = stack.pop()
            if lang == "python" and node.type == "aliased_import":
                name_n = node.child_by_field_name("name")
                alias_n = node.child_by_field_name("alias")
                if name_n and alias_n:
                    aliases[_node_text(alias_n, source)] = _node_text(name_n, source)
            elif lang == "go" and node.type == "import_spec":
                name_n = node.child_by_field_name("name")
                path_n = node.child_by_field_name("path")
                if name_n and path_n:
                    pkg = _strip_quotes(_node_text(path_n, source)).rsplit("/", 1)[-1]
                    aliases[_node_text(name_n, source)] = pkg
            stack.extend(node.children)
        return aliases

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

        for child in node.children:
            self._walk_node(
                node=child,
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

    def _normalize_callee(self, callee: str, aliases: dict[str, str]) -> str:
        if not aliases:
            return callee
        parts = callee.split(".")
        if parts[0] in aliases:
            parts[0] = aliases[parts[0]].rsplit(".", 1)[-1]
            return ".".join(parts)
        return callee

    def _match_rule(self, callee: str, rules: list[SourceRule]) -> SourceRule | None:
        for rule in rules:
            for pattern in rule.call_patterns:
                if (
                    callee == pattern
                    or callee.endswith(f".{pattern}")
                    or callee.endswith(f"::{pattern}")
                ):
                    return rule
        return None

    def _inspect_call(
        self,
        node: tree_sitter.Node,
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
        callee = self._normalize_callee(raw_callee, aliases)
        rule = self._match_rule(callee, rules)
        if rule is None:
            return

        pos_args, kw_args = _extract_call_args(node, source, env)
        line_num = node.start_point[0] + 1
        col_num = node.start_point[1] + 1
        snippet = lines[line_num - 1].strip() if 1 <= line_num <= len(lines) else raw_callee

        algorithm_hint = rule.algorithm
        key_size: int | None = None
        mode: str | None = None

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
            elif isinstance(arg_val, str) and arg_val:
                algorithm_hint = f"{rule.prefix}{arg_val}" if rule.prefix else arg_val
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
        if key_size is None:
            for arg in pos_args:
                if isinstance(arg, dict) and isinstance(arg.get("modulusLength"), int):
                    key_size = int(arg["modulusLength"])
                    break

        if lang == "python" and algorithm_hint == "AES":
            mode = _extract_python_mode(snippet)

        # Refine Rust Aes128Gcm vs Aes256Gcm
        if "Aes128Gcm" in callee:
            algorithm_hint = "AES-128-GCM"
        elif "Aes256Gcm" in callee:
            algorithm_hint = "AES-256-GCM"
        elif "mlkem1024" in callee.lower():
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
