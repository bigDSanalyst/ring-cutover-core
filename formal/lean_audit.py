#!/usr/bin/env python3
"""Source scan of formal/**/*.lean for constructs that weaken or bypass kernel checking.

Audit.lean inspects the compiled environment, which is the stronger check, but it covers only the
RingCutover modules and trusts the options they were compiled with. This scan also covers the
evaluator and the audit itself, and rejects non-ASCII text (homoglyphs, invisible characters).
"""
import re
import sys
from pathlib import Path

FORBIDDEN = re.compile(
    r"\b(?:sorry|admit|native_decide|axiom|opaque|unsafe|partial|extern|implemented_by|csimp"
    r"|skipKernelTC|ofReduceBool|trustCompiler|_unsafe_rec)\b"
)
# Leftmost match wins, so `--` inside a string and `"` inside a comment are both handled.
IN_CODE = re.compile(r"""r"[^"]*"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'|--[^\n]*|/-""", re.S)
IN_COMMENT = re.compile(r"/-|-/")


def strip_strings_and_comments(src: str) -> str:
    """Remove string and character literals and (nested) comments, keeping line numbers."""
    out, pos, depth = [], 0, 0
    while m := (IN_COMMENT if depth else IN_CODE).search(src, pos):
        if depth:
            out.append("\n" * src.count("\n", pos, m.start()))
        else:
            out.append(src[pos:m.start()])
            out.append("\n" * m.group().count("\n"))
        depth += {"/-": 1, "-/": -1}.get(m.group(), 0)
        pos = m.end()
    if depth:
        raise ValueError("unterminated block comment")
    return "".join(out) + src[pos:]


def scan(path: Path) -> list:
    raw = path.read_bytes()
    if not raw.isascii():
        return [f"{path}: non-ASCII byte"]
    code = strip_strings_and_comments(raw.decode("ascii"))
    return [
        f"{path}:{code.count(chr(10), 0, m.start()) + 1}: forbidden construct {m.group()!r}"
        for m in FORBIDDEN.finditer(code)
    ]


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
    files = [p for p in sorted(root.rglob("*.lean")) if ".lake" not in p.parts]
    errors = [e for p in files for e in scan(p)] if files else [f"no .lean files under {root}"]
    for e in errors:
        print(f"SOURCE SCAN FAIL: {e}", file=sys.stderr)
    if not errors:
        print(f"SOURCE SCAN PASS: {len(files)} files")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
