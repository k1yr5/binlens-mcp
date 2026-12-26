"""A small, dependency-free "YARA-lite" string/regex rule engine.

Two input forms are accepted:

1. YARA-like source text::

       rule Beacon {
         meta:
           author = "team"
         strings:
           $url = "http://" nocase
           $wide = "powershell" wide
           $re = /cmd(?:\\.exe)?\\s+\\/c/i
         condition:
           any of them
       }

2. Structured rules (JSON objects) with ``name``, ``strings`` (a list of
   ``{id, type: "string"|"regex", value, ...modifiers}`` or a mapping of id to
   value/object), and ``condition`` (default ``"any of them"``).

Supported modifiers for literal strings: ``nocase``, ``ascii``, ``wide`` (or
``utf16le``). As in YARA, a literal with only ``wide`` searches UTF-16LE and
not ASCII; add ``ascii`` to search both encodings, and ``\\xNN`` escapes inside
string literals stand for raw bytes. Supported for regex: ``i``/``nocase``,
``m``/``multiline``, ``s``/``dotall``. Conditions support ``any/all/none of
them``, ``N of them``, ``$id`` references, ``and``, ``or``, ``not``,
parentheses, ``true`` and ``false``. Matches include byte offsets into the
original file.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .errors import BinLensError, InvalidArgument
from .regex_safety import RegexSafetyError, compile_safe_regex
from .util import check_path_argument, hex_addr, read_binary

MAX_HITS_PER_PATTERN = 1000
MAX_RULES = 1000
MAX_PATTERNS_PER_RULE = 512
MAX_PREVIEW_CHARS = 200
MAX_CONDITION_LENGTH = 262_144
MAX_CONDITION_TOKENS = 200_000
MAX_CONDITION_DEPTH = 64
MAX_CONDITION_INT_DIGITS = 9
MAX_META_INT_DIGITS = 18
MAX_REGEX_SCAN_BYTES = 16 * 1024 * 1024

NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PATTERN_ID_RE = re.compile(r"^\$[A-Za-z0-9_]+$")
RULE_START_RE = re.compile(r"(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*", re.IGNORECASE)
SECTION_RE = re.compile(r"^\s*(meta|strings|condition)\s*:\s*(.*)$", re.IGNORECASE)
DSL_PATTERN_RE = re.compile(
    r'^\s*(\$[A-Za-z0-9_]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|/((?:[^/\\]|\\.)*)/([A-Za-z]*))\s*(.*?)\s*$'
)
META_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


# ---------------------------------------------------------------------------
# DSL parsing
# ---------------------------------------------------------------------------


def _strip_comments(src: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    in_str = False
    in_regex = False
    in_class = False
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                in_regex = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] not in "\r\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            if end == -1:
                raise InvalidArgument("Unterminated block comment in YARA-lite rules")
            out.append(" ")
            i = end + 2
            continue
        if c == "/":
            in_regex = True
            in_class = False
            out.append(c)
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _find_matching_brace(src: str, brace_index: int) -> int:
    depth = 0
    i = brace_index
    n = len(src)
    in_str = False
    in_regex = False
    in_class = False
    while i < n:
        c = src[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            if c == "\\":
                i += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                in_regex = False
            i += 1
            continue
        if c == '"':
            in_str = True
            i += 1
            continue
        if c == "/":
            in_regex = True
            in_class = False
            i += 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _unescape_literal(raw: str, rule_name: str, *, raw_high_bytes: bool = False) -> str:
    """Unescape a YARA-lite quoted literal.

    With ``raw_high_bytes`` (string patterns), ``\\xNN`` escapes for NN >= 0x80
    are kept as surrogate-escaped code points (U+DC80..U+DCFF) so the literal
    encoders can emit the original raw byte. Meta values keep plain text
    semantics instead.
    """

    out: list[str] = []
    i = 0
    n = len(raw)
    simple = {"n": "\n", "r": "\r", "t": "\t", "0": "\x00", "\\": "\\", '"': '"', "'": "'"}
    while i < n:
        c = raw[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        if i + 1 >= n:
            raise InvalidArgument(f"Rule {rule_name!r}: dangling backslash in string literal", details={"rule": rule_name})
        esc = raw[i + 1]
        if esc in simple:
            out.append(simple[esc])
            i += 2
        elif esc == "x":
            hex_digits = raw[i + 2 : i + 4]
            if len(hex_digits) != 2 or not re.fullmatch(r"[0-9a-fA-F]{2}", hex_digits):
                raise InvalidArgument(
                    f"Rule {rule_name!r}: \\x escape needs two hex digits", details={"rule": rule_name}
                )
            code = int(hex_digits, 16)
            if raw_high_bytes and code >= 0x80:
                out.append(chr(0xDC00 + code))
            else:
                out.append(chr(code))
            i += 4
        else:
            raise InvalidArgument(
                f"Rule {rule_name!r}: unsupported escape sequence \\{esc} in string literal",
                details={"rule": rule_name, "escape": "\\" + esc},
            )
    return "".join(out)


def _parse_dsl_pattern(line: str, rule_name: str) -> dict[str, Any]:
    m = DSL_PATTERN_RE.match(line)
    if not m:
        raise InvalidArgument(
            f"Rule {rule_name!r}: cannot parse strings entry {line.strip()!r}",
            details={"rule": rule_name, "line": line.strip()},
        )
    pid, literal, regex_body, regex_flags, modifiers_text = m.groups()
    modifiers = modifiers_text.split()
    if literal is not None:
        value = _unescape_literal(literal, rule_name, raw_high_bytes=True)
        kind = "string"
        nocase = False
        wide = False
        has_ascii_modifier = False
        for mod in modifiers:
            low = mod.lower()
            if low == "nocase":
                nocase = True
            elif low == "wide" or low == "utf16le":
                wide = True
            elif low == "ascii":
                has_ascii_modifier = True
            else:
                raise InvalidArgument(
                    f"Rule {rule_name!r}: unsupported string modifier {mod!r}",
                    details={"rule": rule_name, "modifier": mod},
                )
        # YARA semantics: plain literals search ASCII only, and `wide` replaces
        # ASCII unless `ascii` is listed as well. Previously `ascii` was a no-op
        # and `wide` alone searched both encodings.
        ascii_mode = has_ascii_modifier or not wide
        return {
            "id": pid,
            "type": kind,
            "value": value,
            "nocase": nocase,
            "ascii": ascii_mode,
            "wide": wide,
            "multiline": False,
            "dotall": False,
        }

    kind = "regex"
    value = regex_body or ""
    nocase = multiline = dotall = False
    for ch in regex_flags:
        if ch == "i":
            nocase = True
        elif ch == "m":
            multiline = True
        elif ch == "s":
            dotall = True
        else:
            raise InvalidArgument(
                f"Rule {rule_name!r}: unsupported regex flag {ch!r}",
                details={"rule": rule_name, "flag": ch},
            )
    for mod in modifiers:
        low = mod.lower()
        if low == "nocase":
            nocase = True
        else:
            raise InvalidArgument(
                f"Rule {rule_name!r}: unsupported regex modifier {mod!r}",
                details={"rule": rule_name, "modifier": mod},
            )
    return {
        "id": pid,
        "type": kind,
        "value": value,
        "nocase": nocase,
        "ascii": True,
        "wide": False,
        "multiline": multiline,
        "dotall": dotall,
    }


def _parse_meta(section_lines: list[str], rule_name: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for line in section_lines:
        if not line.strip():
            continue
        m = META_LINE_RE.match(line)
        if not m:
            raise InvalidArgument(
                f"Rule {rule_name!r}: cannot parse meta line {line.strip()!r}", details={"rule": rule_name}
            )
        key, raw = m.groups()
        if raw.startswith('"'):
            if not re.fullmatch(r'"(?:[^"\\]|\\.)*"', raw):
                raise InvalidArgument(
                    f"Rule {rule_name!r}: malformed quoted meta value for {key}", details={"rule": rule_name}
                )
            meta[key] = _unescape_literal(raw[1:-1], rule_name)
        elif raw.lower() == "true":
            meta[key] = True
        elif raw.lower() == "false":
            meta[key] = False
        elif re.fullmatch(r"-?\d+", raw):
            digits = raw.lstrip("-")
            if len(digits) > MAX_META_INT_DIGITS:
                raise InvalidArgument(
                    f"Rule {rule_name!r}: meta integer for {key} is too large",
                    details={"rule": rule_name, "meta_key": key, "limit": MAX_META_INT_DIGITS},
                )
            try:
                meta[key] = int(raw)
            except ValueError as exc:
                raise InvalidArgument(
                    f"Rule {rule_name!r}: meta integer for {key} is invalid",
                    details={"rule": rule_name, "meta_key": key},
                ) from exc
        else:
            meta[key] = raw
    return meta


SECTION_LABEL_AT_RE = re.compile(r"(meta|strings|condition)\s*:", re.IGNORECASE)


def _split_rule_sections(body: str, rule_name: str) -> dict[str, list[str]]:
    """Split a rule body into sections, honouring string/regex literals.

    Labels normally sit at the start of a line, but this scanner also accepts
    compact one-line rules such as ``strings: $a = "x" condition: any of them``.
    """

    sections: dict[str, list[str]] = {}
    current: str | None = None
    buf: list[str] = []

    def flush() -> None:
        if current is None:
            return
        text = "".join(buf)
        buf.clear()
        if text.strip():
            sections[current].extend(text.splitlines())

    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c == '"':
            # Copy a string literal verbatim.
            buf.append(c)
            i += 1
            while i < n:
                ch = body[i]
                buf.append(ch)
                i += 1
                if ch == "\\" and i < n:
                    buf.append(body[i])
                    i += 1
                elif ch == '"':
                    break
            continue
        if c == "/":
            # Copy a regex literal verbatim, tracking character classes.
            buf.append(c)
            i += 1
            in_class = False
            while i < n:
                ch = body[i]
                buf.append(ch)
                i += 1
                if ch == "\\" and i < n:
                    buf.append(body[i])
                    i += 1
                elif ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
            continue
        if i == 0 or body[i - 1].isspace() or body[i - 1] == ";":
            m = SECTION_LABEL_AT_RE.match(body, i)
            if m:
                if current is None:
                    if "".join(buf).strip():
                        raise InvalidArgument(
                            f"Rule {rule_name!r}: expected meta:, strings:, or condition: before {''.join(buf).strip()!r}",
                            details={"rule": rule_name},
                        )
                else:
                    flush()
                key = m.group(1).lower()
                if key in sections:
                    raise InvalidArgument(
                        f"Rule {rule_name!r}: duplicate '{key}:' section", details={"rule": rule_name, "section": key}
                    )
                sections[key] = []
                current = key
                i = m.end()
                continue
        buf.append(c)
        i += 1
    if current is None:
        if "".join(buf).strip():
            raise InvalidArgument(
                f"Rule {rule_name!r}: expected meta:, strings:, or condition: before {''.join(buf).strip()!r}",
                details={"rule": rule_name},
            )
    else:
        flush()
    return sections


def _parse_dsl_rules(source: str) -> list[dict[str, Any]]:
    src = _strip_comments(source)
    pos = 0
    n = len(src)
    raw_rules: list[dict[str, Any]] = []
    while True:
        while pos < n and src[pos].isspace():
            pos += 1
        if pos >= n:
            break
        m = RULE_START_RE.match(src, pos)
        if not m:
            snippet = src[pos : pos + 40].replace("\n", " ")
            raise InvalidArgument(
                f"YARA-lite parse error: expected 'rule <name>' near {snippet!r}", details={"offset": pos}
            )
        name = m.group(1)
        pos = m.end()
        tags: list[str] = []
        while pos < n and src[pos].isspace():
            pos += 1
        if pos < n and src[pos] == ":":
            brace = src.find("{", pos + 1)
            if brace == -1:
                raise InvalidArgument(f"Rule {name!r}: missing '{{' after tags", details={"rule": name})
            tags = src[pos + 1 : brace].split()
            for tag in tags:
                if not NAME_RE.match(tag):
                    raise InvalidArgument(
                        f"Rule {name!r}: invalid tag {tag!r}", details={"rule": name, "tag": tag}
                    )
            pos = brace
        while pos < n and src[pos].isspace():
            pos += 1
        if pos >= n or src[pos] != "{":
            raise InvalidArgument(f"Rule {name!r}: expected '{{' to open the rule body", details={"rule": name})
        end = _find_matching_brace(src, pos)
        if end == -1:
            raise InvalidArgument(f"Rule {name!r}: missing closing '}}'", details={"rule": name})
        body = src[pos + 1 : end]
        pos = end + 1

        sections = _split_rule_sections(body, name)
        if "condition" not in sections:
            raise InvalidArgument(f"Rule {name!r}: missing condition: section", details={"rule": name})
        patterns: list[dict[str, Any]] = []
        for line in sections.get("strings", []):
            if not line.strip():
                continue
            patterns.append(_parse_dsl_pattern(line, name))
        meta = _parse_meta(sections.get("meta", []), name)
        condition = " ".join(line.strip() for line in sections["condition"] if line.strip()).strip()
        raw_rules.append(
            {
                "name": name,
                "tags": tags,
                "meta": meta,
                "patterns": patterns,
                "condition": condition,
            }
        )
    if not raw_rules:
        raise InvalidArgument("No rules found in YARA-lite source")
    return raw_rules


# ---------------------------------------------------------------------------
# Structured rules
# ---------------------------------------------------------------------------


def _bool_field(raw: dict[str, Any], key: str, default: bool, rule_name: str) -> bool:
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise InvalidArgument(
            f"Rule {rule_name!r}: pattern field {key!r} must be a boolean",
            details={"rule": rule_name, "field": key},
        )
    return value


def _normalize_pattern(raw: Any, rule_name: str, auto_id: str | None = None) -> dict[str, Any]:
    if isinstance(raw, str):
        if auto_id is None:
            raise InvalidArgument(
                f"Rule {rule_name!r}: string pattern shorthand requires an id from context",
                details={"rule": rule_name},
            )
        raw = {"id": auto_id, "type": "string", "value": raw}
    if not isinstance(raw, dict):
        raise InvalidArgument(
            f"Rule {rule_name!r}: each pattern must be an object", details={"rule": rule_name}
        )
    pid = raw.get("id", auto_id)
    if not isinstance(pid, str) or not PATTERN_ID_RE.match(pid):
        raise InvalidArgument(
            f"Rule {rule_name!r}: pattern id must look like '$a' (got {pid!r})",
            details={"rule": rule_name, "pattern_id": pid},
        )
    kind_raw = raw.get("type")
    if "regex" in raw and "value" not in raw and "pattern" not in raw:
        kind = "regex"
        value = raw.get("regex")
    else:
        value = raw.get("value", raw.get("pattern"))
        kind = kind_raw if kind_raw is not None else ("regex" if "regex" in raw else "string")
    if not isinstance(kind, str):
        raise InvalidArgument(f"Rule {rule_name!r}: pattern type must be a string", details={"rule": rule_name})
    kind_low = kind.lower()
    if kind_low in ("string", "literal"):
        kind_low = "string"
    elif kind_low != "regex":
        raise InvalidArgument(
            f"Rule {rule_name!r}: unsupported pattern type {kind!r} (use 'string' or 'regex')",
            details={"rule": rule_name, "pattern_id": pid, "type": kind},
        )
    if not isinstance(value, str) or value == "":
        raise InvalidArgument(
            f"Rule {rule_name!r}: pattern {pid} needs a non-empty string value",
            details={"rule": rule_name, "pattern_id": pid},
        )
    nocase = _bool_field(raw, "nocase", False, rule_name)
    wide = _bool_field(raw, "wide", False, rule_name)
    ascii_mode = _bool_field(raw, "ascii", True, rule_name)
    multiline = _bool_field(raw, "multiline", False, rule_name)
    dotall = _bool_field(raw, "dotall", False, rule_name)
    if kind_low == "string":
        if multiline or dotall:
            raise InvalidArgument(
                f"Rule {rule_name!r}: pattern {pid} uses regex-only modifier on a string pattern",
                details={"rule": rule_name, "pattern_id": pid},
            )
        if not ascii_mode and not wide:
            raise InvalidArgument(
                f"Rule {rule_name!r}: pattern {pid} has neither ascii nor wide enabled",
                details={"rule": rule_name, "pattern_id": pid},
            )
    else:
        if wide:
            raise InvalidArgument(
                f"Rule {rule_name!r}: pattern {pid} uses 'wide', which is not supported for regex patterns",
                details={"rule": rule_name, "pattern_id": pid},
            )
        ascii_mode = True
        # Regex is compiled here, with static anti-backtracking checks, so
        # invalid or dangerous patterns fail with a rule-specific structured error.
        flags = (re.IGNORECASE if nocase else 0) | (re.MULTILINE if multiline else 0) | (re.DOTALL if dotall else 0)
        try:
            compiled = compile_safe_regex(value, flags)
        except RegexSafetyError as exc:
            raise InvalidArgument(
                f"Rule {rule_name!r}: invalid or unsafe regex in {pid}: {exc}",
                details={"rule": rule_name, "pattern_id": pid, "reason": str(exc)},
            ) from exc
        empty_hit = compiled.match("") is not None
        if not empty_hit:
            for probe in ("a", "A", "0", " ", "aa"):
                match = compiled.search(probe)
                if match is not None and match.start() == match.end():
                    empty_hit = True
                    break
        if empty_hit:
            raise InvalidArgument(
                f"Rule {rule_name!r}: regex in {pid} must not match the empty string",
                details={"rule": rule_name, "pattern_id": pid},
            )
    result: dict[str, Any] = {
        "id": pid,
        "kind": kind_low,
        "value": value,
        "nocase": nocase,
        "ascii": ascii_mode,
        "wide": wide,
        "multiline": multiline,
        "dotall": dotall,
    }
    if kind_low == "regex":
        result["compiled"] = compiled
    return result


def _structured_patterns(raw: dict[str, Any], rule_name: str) -> list[dict[str, Any]]:
    source = raw.get("strings", raw.get("patterns"))
    if source is None:
        if "regex" in raw or "value" in raw or "pattern" in raw:
            single = {
                k: raw[k]
                for k in ("regex", "value", "pattern", "nocase", "wide", "ascii", "multiline", "dotall")
                if k in raw
            }
            single["id"] = "$a"
            single["type"] = "regex" if "regex" in raw else raw.get("type", "string")
            source = [single]
        else:
            source = []
    patterns: list[dict[str, Any]] = []
    if isinstance(source, dict):
        for pid, spec in source.items():
            if isinstance(spec, str):
                spec = {"id": pid, "type": "string", "value": spec}
            elif isinstance(spec, dict):
                spec = dict(spec)
                spec.setdefault("id", pid)
            else:
                raise InvalidArgument(
                    f"Rule {rule_name!r}: pattern {pid!r} must be a string or object",
                    details={"rule": rule_name, "pattern_id": str(pid)},
                )
            patterns.append(_normalize_pattern(spec, rule_name))
    elif isinstance(source, list):
        for i, spec in enumerate(source):
            auto_id = None if isinstance(spec, dict) else f"$s{i + 1}"
            patterns.append(_normalize_pattern(spec, rule_name, auto_id=auto_id))
    else:
        raise InvalidArgument(
            f"Rule {rule_name!r}: 'strings' must be a list or object", details={"rule": rule_name}
        )
    return patterns


# ---------------------------------------------------------------------------
# Condition parser / evaluator
# ---------------------------------------------------------------------------


class _ConditionParser:
    def __init__(self, condition: str, pattern_ids: set[str], rule_name: str):
        self.condition = condition
        self.pattern_ids = pattern_ids
        self.rule_name = rule_name
        if len(condition) > MAX_CONDITION_LENGTH:
            raise InvalidArgument(
                f"Rule {rule_name!r}: condition is too long ({len(condition)} characters; limit {MAX_CONDITION_LENGTH})",
                details={"rule": rule_name, "length": len(condition), "limit": MAX_CONDITION_LENGTH},
            )
        self.tokens: list[tuple[str, Any]] = []
        self.pos = 0
        self._tokenize()

    def _error(self, message: str) -> InvalidArgument:
        return InvalidArgument(
            f"Rule {self.rule_name!r}: invalid condition: {message}",
            details={"rule": self.rule_name, "condition": self.condition[:300]},
        )

    def _emit(self, kind: str, value: Any) -> None:
        if len(self.tokens) >= MAX_CONDITION_TOKENS:
            raise self._error(f"condition has too many tokens (limit {MAX_CONDITION_TOKENS})")
        self.tokens.append((kind, value))

    def _tokenize(self) -> None:
        s = self.condition
        i = 0
        n = len(s)
        while i < n:
            c = s[i]
            if c.isspace():
                i += 1
                continue
            if c == "(":
                self._emit("LP", "(")
                i += 1
            elif c == ")":
                self._emit("RP", ")")
                i += 1
            elif c == "$":
                m = re.match(r"\$[A-Za-z0-9_]+", s[i:])
                if not m:
                    raise self._error("malformed pattern reference")
                self._emit("REF", m.group(0))
                i += len(m.group(0))
            elif c.isascii() and c.isdigit():
                m = re.match(r"[0-9]+", s[i:])
                if not m:
                    raise self._error("malformed integer literal")
                digits = m.group(0)
                if len(digits) > MAX_CONDITION_INT_DIGITS:
                    raise self._error("integer literal is too large")
                self._emit("INT", int(digits))
                i += len(digits)
            elif c.isascii() and (c.isalpha() or c == "_"):
                m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", s[i:])
                if not m:
                    raise self._error("malformed identifier")
                self._emit("IDENT", m.group(0))
                i += len(m.group(0))
            else:
                raise self._error(f"unexpected character {c!r}")

    def _peek(self) -> tuple[str, Any] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> tuple[str, Any]:
        tok = self._peek()
        if tok is None:
            raise self._error("unexpected end of condition")
        self.pos += 1
        return tok

    def _accept_kw(self, word: str) -> bool:
        tok = self._peek()
        if tok is not None and tok[0] == "IDENT" and tok[1].lower() == word:
            self.pos += 1
            return True
        return False

    def _expect_kw(self, word: str) -> None:
        if not self._accept_kw(word):
            tok = self._peek()
            got = tok[1] if tok else "end of condition"
            raise self._error(f"expected {word!r}, got {got!r}")

    def _expect(self, kind: str) -> tuple[str, Any]:
        tok = self._take()
        if tok[0] != kind:
            raise self._error(f"unexpected token {tok[1]!r}")
        return tok

    def parse(self) -> tuple[Any, ...]:
        if not self.tokens:
            raise self._error("condition is empty")
        node = self._parse_or(0)
        if self._peek() is not None:
            raise self._error(f"unexpected trailing token {self._peek()[1]!r}")
        return node

    def _parse_or(self, depth: int) -> tuple[Any, ...]:
        nodes = [self._parse_and(depth)]
        while self._accept_kw("or"):
            nodes.append(self._parse_and(depth))
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def _parse_and(self, depth: int) -> tuple[Any, ...]:
        nodes = [self._parse_not(depth)]
        while self._accept_kw("and"):
            nodes.append(self._parse_not(depth))
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def _parse_not(self, depth: int) -> tuple[Any, ...]:
        if self._accept_kw("not"):
            if depth + 1 > MAX_CONDITION_DEPTH:
                raise self._error(f"condition is nested too deeply (limit {MAX_CONDITION_DEPTH})")
            return ("not", self._parse_not(depth + 1))
        return self._parse_primary(depth)

    def _parse_primary(self, depth: int) -> tuple[Any, ...]:
        tok = self._peek()
        if tok is None:
            raise self._error("expected an expression")
        if tok[0] == "LP":
            self._take()
            if depth + 1 > MAX_CONDITION_DEPTH:
                raise self._error(f"condition is nested too deeply (limit {MAX_CONDITION_DEPTH})")
            node = self._parse_or(depth + 1)
            self._expect("RP")
            return node
        if tok[0] == "REF":
            self._take()
            if tok[1] not in self.pattern_ids:
                raise self._error(f"unknown pattern reference {tok[1]}")
            return ("ref", tok[1])
        if tok[0] == "INT":
            self._take()
            self._expect_kw("of")
            self._expect_kw("them")
            return ("atleast", tok[1])
        if tok[0] == "IDENT":
            low = tok[1].lower()
            if low in ("true", "false"):
                self._take()
                return ("const", low == "true")
            if low in ("any", "all", "none"):
                self._take()
                self._expect_kw("of")
                self._expect_kw("them")
                return ("quant", low)
        raise self._error(f"unexpected token {tok[1]!r}")


def _eval_condition(node: tuple[Any, ...], matched: set[str], all_ids: set[str]) -> bool:
    op = node[0]
    if op == "const":
        return bool(node[1])
    if op == "ref":
        return node[1] in matched
    if op == "not":
        return not _eval_condition(node[1], matched, all_ids)
    if op == "and":
        return all(_eval_condition(child, matched, all_ids) for child in node[1])
    if op == "or":
        return any(_eval_condition(child, matched, all_ids) for child in node[1])
    if op == "atleast":
        return len(matched) >= int(node[1])
    if op == "quant":
        kind = node[1]
        if kind == "any":
            return len(matched) > 0
        if kind == "all":
            return bool(all_ids) and matched == all_ids
        if kind == "none":
            return len(matched) == 0
    raise BinLensError(f"Internal error: unknown condition node {op}", code="internal_error")


def _build_rule(raw: dict[str, Any], index: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise InvalidArgument(f"Rule at index {index} must be an object", details={"rule_index": index})
    name = raw.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise InvalidArgument(
            f"Rule at index {index} needs a valid identifier name", details={"rule_index": index, "name": name}
        )
    tags_raw = raw.get("tags", [])
    if isinstance(tags_raw, str):
        tags = tags_raw.split()
    elif isinstance(tags_raw, list) and all(isinstance(t, str) for t in tags_raw):
        tags = list(tags_raw)
    else:
        raise InvalidArgument(f"Rule {name!r}: 'tags' must be a list of strings", details={"rule": name})
    for tag in tags:
        if not NAME_RE.match(tag):
            raise InvalidArgument(f"Rule {name!r}: invalid tag {tag!r}", details={"rule": name, "tag": tag})
    meta = raw.get("meta", {})
    if not isinstance(meta, dict):
        raise InvalidArgument(f"Rule {name!r}: 'meta' must be an object", details={"rule": name})

    patterns = _structured_patterns(raw, name)
    if not patterns:
        raise InvalidArgument(
            f"Rule {name!r}: at least one string/regex pattern is required", details={"rule": name}
        )
    if len(patterns) > MAX_PATTERNS_PER_RULE:
        raise InvalidArgument(
            f"Rule {name!r}: too many patterns (limit {MAX_PATTERNS_PER_RULE})",
            details={"rule": name, "pattern_count": len(patterns)},
        )
    seen: set[str] = set()
    for pat in patterns:
        if pat["id"] in seen:
            raise InvalidArgument(
                f"Rule {name!r}: duplicate pattern id {pat['id']}", details={"rule": name, "pattern_id": pat["id"]}
            )
        seen.add(pat["id"])

    condition = raw.get("condition", "any of them")
    if not isinstance(condition, str) or not condition.strip():
        raise InvalidArgument(f"Rule {name!r}: condition must be a non-empty string", details={"rule": name})
    condition = condition.strip()
    ast = _ConditionParser(condition, seen, name).parse()
    return {
        "name": name,
        "tags": tags,
        "meta": meta,
        "patterns": patterns,
        "pattern_ids": seen,
        "condition": condition,
        "condition_ast": ast,
    }


def _normalize_rules(rules: Any) -> list[dict[str, Any]]:
    if isinstance(rules, str):
        if rules.startswith("\ufeff"):
            rules = rules.lstrip("\ufeff")
        stripped = rules.strip()
        if stripped.startswith(("[", "{")):
            try:
                decoded = json.loads(stripped)
            except (ValueError, RecursionError, OverflowError):
                decoded = None
            if isinstance(decoded, (list, dict)):
                return _normalize_rules(decoded)
        raw_rules = _parse_dsl_rules(rules)
    elif isinstance(rules, dict):
        raw_rules = [rules]
    elif isinstance(rules, list):
        raw_rules = rules
    else:
        raise InvalidArgument(
            "'rules' must be a YARA-lite source string or a list of rule objects",
            details={"argument": "rules", "got": type(rules).__name__},
        )
    if not raw_rules:
        raise InvalidArgument("'rules' must contain at least one rule", details={"argument": "rules"})
    if len(raw_rules) > MAX_RULES:
        raise InvalidArgument(
            f"Too many rules (limit {MAX_RULES})", details={"rule_count": len(raw_rules), "limit": MAX_RULES}
        )
    built = [_build_rule(raw, i) for i, raw in enumerate(raw_rules)]
    names: set[str] = set()
    for rule in built:
        if rule["name"] in names:
            raise InvalidArgument(f"Duplicate rule name {rule['name']!r}", details={"rule": rule["name"]})
        names.add(rule["name"])
    return built


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def _preview_bytes(data: bytes, offset: int, length: int, encoding: str) -> str:
    raw = data[offset : offset + length]
    if encoding == "utf16le":
        text = raw.decode("utf-16-le", errors="replace")
    else:
        text = raw.decode("latin-1", errors="replace")
    if len(text) > MAX_PREVIEW_CHARS:
        return text[:MAX_PREVIEW_CHARS] + "..."
    return text


def _encode_ascii_literal(value: str) -> bytes:
    """UTF-8 bytes for literal text; surrogate-escaped code points become raw bytes."""

    return value.encode("utf-8", errors="surrogateescape")


def _encode_wide_literal(value: str) -> bytes:
    """UTF-16LE bytes for literal text; a raw-byte escape ``\\xNN`` becomes ``NN 00``."""

    out = bytearray()
    for ch in value:
        code = ord(ch)
        if 0xDC80 <= code <= 0xDCFF:
            out.append(code - 0xDC00)
            out.append(0)
        else:
            out.extend(ch.encode("utf-16-le"))
    return bytes(out)


def _find_literal_hits(
    haystack: bytes,
    needle: bytes,
    *,
    encoding: str,
    limit: int,
    data: bytes,
) -> tuple[list[tuple[int, int, str]], bool]:
    hits: list[tuple[int, int, str]] = []
    if not needle:
        return hits, False
    start = 0
    truncated = False
    n = len(needle)
    while True:
        idx = haystack.find(needle, start)
        if idx == -1:
            break
        if len(hits) >= limit:
            truncated = True
            break
        hits.append((idx, n, encoding))
        start = idx + 1
    return hits, truncated


def _search_pattern(
    pat: dict[str, Any],
    data: bytes,
    lower_data: bytes | None,
    text_data: str | None,
    rule_name: str,
) -> tuple[list[dict[str, Any]], bool]:
    """Return (hits, truncated) for a single normalised pattern."""

    if pat["kind"] == "regex":
        compiled = pat.get("compiled")
        if compiled is None:
            flags = (re.IGNORECASE if pat["nocase"] else 0) | (re.MULTILINE if pat["multiline"] else 0) | (re.DOTALL if pat["dotall"] else 0)
            compiled = compile_safe_regex(pat["value"], flags)
        text = text_data or ""
        hits: list[dict[str, Any]] = []
        truncated = False
        for match in compiled.finditer(text):
            if match.start() == match.end():
                continue
            if len(hits) >= MAX_HITS_PER_PATTERN:
                truncated = True
                break
            offset = match.start()
            length = match.end() - offset
            matched = match.group(0)
            if len(matched) > MAX_PREVIEW_CHARS:
                matched = matched[:MAX_PREVIEW_CHARS] + "..."
            hits.append(
                {
                    "offset": offset,
                    "offset_hex": hex_addr(offset),
                    "length": length,
                    "encoding": "regex",
                    "matched": matched,
                }
            )
        return hits, truncated

    value = pat["value"]
    raw_hits: list[tuple[int, int, str]] = []
    truncated = False
    if pat["ascii"]:
        needle = _encode_ascii_literal(value)
        hay = lower_data if pat["nocase"] and lower_data is not None else data
        if pat["nocase"]:
            needle = needle.lower()
        h, trunc = _find_literal_hits(hay, needle, encoding="ascii", limit=MAX_HITS_PER_PATTERN, data=data)
        raw_hits.extend(h)
        truncated = truncated or trunc
    if pat["wide"]:
        needle = _encode_wide_literal(value)
        hay = lower_data if pat["nocase"] and lower_data is not None else data
        if pat["nocase"]:
            needle = needle.lower()
        remaining = max(0, MAX_HITS_PER_PATTERN - len(raw_hits))
        h, trunc = _find_literal_hits(hay, needle, encoding="utf16le", limit=remaining, data=data)
        raw_hits.extend(h)
        truncated = truncated or trunc
    raw_hits.sort(key=lambda item: (item[0], item[2]))
    raw_hits = raw_hits[:MAX_HITS_PER_PATTERN]
    hits = [
        {
            "offset": off,
            "offset_hex": hex_addr(off),
            "length": length,
            "encoding": encoding,
            "matched": _preview_bytes(data, off, length, encoding),
        }
        for off, length, encoding in raw_hits
    ]
    return hits, truncated


def scan_yara_lite(path: Any, rules: Any) -> dict[str, Any]:
    """Scan *path* with YARA-lite rules and report rule matches with offsets."""

    p = check_path_argument(path)
    normalized = _normalize_rules(rules)
    data = read_binary(p)
    needs_lower = any(
        pat["kind"] == "string" and pat["nocase"] for rule in normalized for pat in rule["patterns"]
    )
    needs_text = any(pat["kind"] == "regex" for rule in normalized for pat in rule["patterns"])
    lower_data = data.lower() if needs_lower else None
    regex_scan_truncated = bool(needs_text and len(data) > MAX_REGEX_SCAN_BYTES)
    text_data = data[:MAX_REGEX_SCAN_BYTES].decode("latin-1") if needs_text else None

    rule_results: list[dict[str, Any]] = []
    matched_rule_count = 0
    total_hits = 0
    for rule in normalized:
        matched_ids: set[str] = set()
        flat_hits: list[dict[str, Any]] = []
        rule_truncated = False
        for pat in rule["patterns"]:
            hits, truncated = _search_pattern(pat, data, lower_data, text_data, rule["name"])
            rule_truncated = rule_truncated or truncated
            if hits:
                matched_ids.add(pat["id"])
            for hit in hits:
                entry = {"string_id": pat["id"]}
                entry.update(hit)
                flat_hits.append(entry)
        matched = _eval_condition(rule["condition_ast"], matched_ids, rule["pattern_ids"])
        flat_hits.sort(key=lambda h: (h["offset"], h["string_id"]))
        if matched:
            matched_rule_count += 1
        total_hits += len(flat_hits)
        rule_results.append(
            {
                "name": rule["name"],
                "tags": rule["tags"],
                "meta": rule["meta"],
                "matched": matched,
                "condition": rule["condition"],
                "matched_string_ids": sorted(matched_ids),
                "hit_count": len(flat_hits),
                "truncated": rule_truncated,
                "hits": flat_hits,
            }
        )

    return {
        "path": p,
        "file_size": len(data),
        "rule_count": len(rule_results),
        "matched_rule_count": matched_rule_count,
        "total_hits": total_hits,
        "regex_scan_limit_bytes": MAX_REGEX_SCAN_BYTES,
        "regex_scan_truncated": regex_scan_truncated,
        "rules": rule_results,
    }
