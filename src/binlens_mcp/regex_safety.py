"""Static safety checks for user-supplied regular expressions.

Python's ``re`` engine is a backtracking matcher with no timeout.  Rather than
running attacker-controlled patterns to completion, binlens rejects patterns
that are known to cause catastrophic (or ambiguous nested) backtracking:

* backreferences (``\\1``, ``(?P=name)``);
* a repeated group whose body already contains a quantifier or alternation
  (``(a+)+``, ``(a*)*``, ``(a|aa)+``);
* oversized patterns, repetition counts, or compiler inputs that overflow the
  standard library parser.

Compilation is also wrapped so ``RecursionError``/``OverflowError``/``ValueError``
from ``re`` become a structured ``RegexSafetyError`` that callers convert to
``InvalidArgument``.
"""

from __future__ import annotations

import re
from typing import Any

MAX_REGEX_PATTERN_LENGTH = 2048
MAX_REGEX_REPEAT = 1024
MAX_REGEX_REPEAT_DIGITS = 6
HEAVY_REPEAT_THRESHOLD = 512

# Python's re also reads {,n} and {,} as quantifiers (0 to n, 0 to unbounded),
# so the minimum count is optional once a comma is present.
_QUANTIFIER_RE = re.compile(r"\{(\d*)(?:,(\d*))?\}")


class RegexSafetyError(ValueError):
    """The pattern is invalid or rejected as unsafe to execute."""


def _fail(reason: str) -> None:
    raise RegexSafetyError(reason)


def _sigs_overlap(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    """Conservative overlap test for adjacent repeated atoms."""

    if a[0] == "any" or b[0] == "any":
        return True
    if a == b:
        return True
    if a[0] == "char" and b[0] == "class":
        return a[1] in b[1]
    if a[0] == "class" and b[0] == "char":
        return b[1] in a[1]
    return False


def validate_regex_safety(pattern: str) -> None:
    """Reject patterns that can trigger catastrophic backtracking.

    The scanner is iterative (no recursion on pattern nesting) and understands
    escapes, character classes, group extension syntax, inline flags, and
    quantifiers including lazy/possessive suffixes.
    """

    if not isinstance(pattern, str):
        _fail("regex pattern must be a string")
    if len(pattern) > MAX_REGEX_PATTERN_LENGTH:
        _fail(
            f"regex pattern is too long ({len(pattern)} characters; limit {MAX_REGEX_PATTERN_LENGTH})"
        )

    n = len(pattern)
    i = 0
    # Each frame tracks quantifier/alternation flags and the signature of the
    # immediately preceding heavy quantifier (if any) for adjacent-overlap checks.
    stack: list[dict[str, Any]] = [{"quant": False, "alt": False, "prev_heavy": None}]
    last_atom: dict[str, Any] | None = None

    def mark_atom(sig: tuple[str, ...] | None = None, info: dict[str, Any] | None = None) -> None:
        nonlocal last_atom
        frame = stack[-1]
        if last_atom is not None and info is None:
            # A second unconsumed atom ends any adjacency with a prior heavy repeat.
            frame["prev_heavy"] = None
        if info is None:
            frame["quant"] = frame["quant"] or False
            frame["alt"] = frame["alt"] or False
            last_atom = {"quant": False, "alt": False, "sig": sig}
            return
        frame["quant"] = frame["quant"] or info["quant"]
        frame["alt"] = frame["alt"] or info["alt"]
        last_atom = {"quant": info["quant"], "alt": info["alt"], "sig": info.get("sig")}

    while i < n:
        c = pattern[i]

        if c == "\\":
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt and nxt in "123456789":
                _fail(f"backreference \\{nxt} is not allowed (possible catastrophic backtracking)")
            if nxt in "bBAZz":
                mark_atom(None)  # zero-width assertion
            elif nxt and nxt in "wdsWDS":
                mark_atom(("cat", nxt))
            elif nxt:
                mark_atom(("char", "\\" + nxt))
            else:
                mark_atom(None)
            i += 2
            continue

        if c == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            closed = False
            while j < n:
                ch = pattern[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "]":
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                _fail("unterminated character class")
            mark_atom(("class", pattern[i:j]))
            i = j
            continue

        if c == "(":
            if pattern.startswith("(?P=", i):
                _fail("named backreferences ((?P=name)) are not allowed (possible catastrophic backtracking)")
            if pattern.startswith("(?#", i):
                end = pattern.find(")", i + 3)
                if end == -1:
                    _fail("unterminated (?#...) comment group")
                i = end + 1
                continue
            j = i + 1
            if j < n and pattern[j] == "?":
                j += 1
                if j >= n:
                    _fail("incomplete group extension")
                ch = pattern[j]
                if ch == "<":
                    if j + 1 < n and pattern[j + 1] in "=!":
                        j += 2
                    else:
                        gt = pattern.find(">", j + 1)
                        if gt == -1:
                            _fail("unterminated lookbehind or group name")
                        j = gt + 1
                elif ch == "P":
                    if j + 1 < n and pattern[j + 1] == "<":
                        gt = pattern.find(">", j + 2)
                        if gt == -1:
                            _fail("unterminated named group")
                        j = gt + 1
                    else:
                        _fail("invalid named group syntax")
                elif ch in ":=!>":
                    j += 1
                else:
                    # Inline flags: (?aiLmsux) or (?aiLmsux:...) or (?aiLmsux-imsx:...)
                    k = j
                    while k < n and pattern[k] not in ":)":
                        k += 1
                    if k >= n:
                        _fail("unterminated group extension")
                    if pattern[k] == ")":
                        # Complete zero-width inline-flag construct; re validates the flags.
                        last_atom = None
                        i = k + 1
                        continue
                    j = k + 1
            stack.append({"quant": False, "alt": False, "prev_heavy": None})
            last_atom = None
            i = j
            continue

        if c == ")":
            if len(stack) == 1:
                _fail("unbalanced parentheses")
            frame = stack.pop()
            info = {"quant": frame["quant"], "alt": frame["alt"], "sig": None}
            parent = stack[-1]
            parent["quant"] = parent["quant"] or info["quant"]
            parent["alt"] = parent["alt"] or info["alt"]
            parent["prev_heavy"] = None
            last_atom = info
            i += 1
            continue

        if c == "|":
            stack[-1]["alt"] = True
            stack[-1]["prev_heavy"] = None
            last_atom = None
            i += 1
            continue

        # Quantifiers and their lazy/possessive suffixes.
        qmax: int | None | object = False  # False means "not a quantifier"
        qend = i
        if c in "*+?":
            if c == "*":
                qmax = None
            elif c == "+":
                qmax = None
            else:
                qmax = 1
            qend = i + 1
            if qend < n and pattern[qend] in "?+":
                qend += 1
        elif c == "{":
            qm = _QUANTIFIER_RE.match(pattern, i)
            # "{}" is a literal in re, only a digit or a comma makes it a quantifier.
            if qm and (qm.group(1) or qm.group(2) is not None):
                low_s, high_s = qm.group(1), qm.group(2)
                if len(low_s) > MAX_REGEX_REPEAT_DIGITS or (high_s and len(high_s) > MAX_REGEX_REPEAT_DIGITS):
                    _fail("repetition count in regex is too large")
                low = int(low_s) if low_s else 0
                if high_s is None:
                    high: int | None = low
                elif high_s == "":
                    high = None
                else:
                    high = int(high_s)
                    if high < low:
                        _fail("invalid repetition range in regex (max < min)")
                if low > MAX_REGEX_REPEAT or (high is not None and high > MAX_REGEX_REPEAT):
                    _fail(f"repetition count exceeds limit {MAX_REGEX_REPEAT}")
                qmax = high
                qend = qm.end()
                if qend < n and pattern[qend] in "?+":
                    qend += 1

        if qmax is not False:
            if last_atom is None:
                _fail("quantifier has nothing to repeat")
            repeating = qmax is None or (isinstance(qmax, int) and qmax >= 2)
            if repeating and (last_atom["quant"] or last_atom["alt"]):
                _fail(
                    "nested or ambiguous quantifier is not allowed "
                    "(possible catastrophic backtracking)"
                )
            heavy = qmax is None or (isinstance(qmax, int) and qmax >= HEAVY_REPEAT_THRESHOLD)
            frame = stack[-1]
            sig = last_atom.get("sig")
            if heavy and sig is not None and frame["prev_heavy"] is not None:
                if _sigs_overlap(sig, frame["prev_heavy"]):
                    _fail(
                        "adjacent overlapping repetitions are not allowed "
                        "(possible catastrophic backtracking)"
                    )
            frame["quant"] = True
            frame["prev_heavy"] = sig if heavy else None
            last_atom = None
            i = qend
            continue

        # Ordinary literal / dot / anchor / brace atom.
        mark_atom(("any",) if c == "." else ("char", c))
        i += 1

    if len(stack) != 1:
        _fail("unbalanced parentheses")


def compile_safe_regex(pattern: str, flags: int = 0) -> re.Pattern[str]:
    """Validate and compile *pattern*, raising RegexSafetyError on any failure."""

    validate_regex_safety(pattern)
    try:
        return re.compile(pattern, flags)
    except Exception as exc:  # re.error, RecursionError, OverflowError, ValueError, ...
        raise RegexSafetyError(f"invalid regular expression: {exc}") from exc
