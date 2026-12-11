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
pattern = re.compile(r'strings\.(Contains|HasPrefix|HasSuffix|EqualFold|Index)\s*\([^)]*"not granted"', re.IGNORECASE | re.DOTALL)

violations = []
for root in search_dirs:
    for path in sorted(pathlib.Path(root).rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        text = path.read_text()
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            violations.append(f"{path}:{line}: {match.group(0).strip()}")

if violations:
    sys.stderr.write('ERROR: untyped "not granted" string matching found in production code:\n')
    for v in violations:
        sys.stderr.write(v + "\n")
    sys.exit(1)
EOF
