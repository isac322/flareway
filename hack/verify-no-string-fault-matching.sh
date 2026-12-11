#!/usr/bin/env bash
set -euo pipefail

# Enforce typed fault/grant classification inside reconciler & translator
# packages: string-sniffing `"not granted"` from condition/compilation
# messages is forbidden outside condition-only observability telemetry.
python3 - <<'EOF'
import pathlib, re, sys

search_dirs = [
    "internal/controller",
    "internal/gatewayapi",
    "internal/cloudflare",
    "internal/cloudflared",
    "internal/xds",
]
pattern = re.compile(r'\bstrings\.(Contains|HasPrefix|HasSuffix|EqualFold|Index)\s*\(')


def extract_call_expr(text: str, open_paren_idx: int) -> str:
    depth = 0
    in_double = False
    in_raw = False
    in_rune = False
    in_line_comment = False
    in_block_comment = False
    escaped = False
    i = open_paren_idx
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_raw:
            if ch == "`":
                in_raw = False
        elif in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_rune:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                in_rune = False
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch == "`":
                in_raw = True
            elif ch == '"':
                in_double = True
            elif ch == "'":
                in_rune = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_paren_idx : i + 1]
        i += 1
    return text[open_paren_idx:]


violations = []
for root in search_dirs:
    for path in sorted(pathlib.Path(root).rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        text = path.read_text()
        for match in pattern.finditer(text):
            call_expr = extract_call_expr(text, match.end() - 1)
            if '"not granted"' in call_expr.lower():
                line = text.count("\n", 0, match.start()) + 1
                snippet = (match.group(0) + call_expr[1:]).splitlines()[0].strip()
                violations.append(f"{path}:{line}: {snippet}")

if violations:
    sys.stderr.write('ERROR: untyped "not granted" string matching found in production code:\n')
    for v in violations:
        sys.stderr.write(v + "\n")
    sys.exit(1)
EOF
