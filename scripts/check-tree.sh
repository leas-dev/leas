#!/usr/bin/env bash
# Tree scan: Tier C generic classes always; identity patterns only when
# supplied out-of-band (env pattern text or pattern file). A Tier-C-only
# pass is generic-only — never an identity-clean claim. Tier L (local
# pre-push) feeds the same script a pattern file via LEAS_SCAN_PATTERNS_FILE.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
report() { # label regex
  local label="$1" regex="$2"
  local hits
  hits="$(grep -rI -n -E --exclude-dir=.git --exclude-dir=target --exclude=check-tree.sh -- "$regex" . 2>/dev/null | head -20 || true)"
  if [ -n "$hits" ]; then
    echo "check-tree: HIT [$label]" >&2
    echo "$hits" >&2
    fail=1
  fi
}

# Credential-shaped URLs: data/doc files only (synthetic example.com UUIDs
# in Rust tests are fixtures by design), example/private hosts excluded.
report_cred() {
  local hits
  hits="$(grep -rI -n -E --exclude-dir=.git --exclude-dir=target \
    --include='*.txt' --include='*.yaml' --include='*.yml' \
    --include='*.json' --include='*.toml' --include='*.md' \
    -- '://[^[:space:]]*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}' . 2>/dev/null \
    | grep -v -E '@([A-Za-z0-9._-]*\.example\b|203\.0\.113\.|192\.0\.2\.|198\.51\.100\.|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|localhost|\[::\])' \
    | grep -v 'Example\*\*:' \
    | head -20 || true)"
  if [ -n "$hits" ]; then
    echo "check-tree: HIT [credential-url]" >&2
    echo "$hits" >&2
    fail=1
  fi
}

# Tier C: generic classes, committed patterns only.
report 'abs-home-path' '/home/[A-Za-z0-9._-]+/'
report_cred
report 'private-key' 'BEGIN [A-Z ]*PRIVATE KEY'
report 'aws-key' 'AKIA[0-9A-Z]{16}'
report 'github-token' '(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})'

# Tier S/L: identity patterns supplied out-of-band, never committed.
pattern_file=""
cleanup=""
if [ -n "${LEAS_SCAN_PATTERNS_FILE:-}" ]; then
  pattern_file="$LEAS_SCAN_PATTERNS_FILE"
  [ -f "$pattern_file" ] || { echo "check-tree: pattern file not found: $pattern_file" >&2; exit 2; }
elif [ -n "${LEAS_SCAN_PATTERNS:-}" ]; then
  pattern_file="$(mktemp)"
  cleanup="$pattern_file"
  printf '%s\n' "$LEAS_SCAN_PATTERNS" >"$pattern_file"
fi

if [ -n "$pattern_file" ]; then
  echo "check-tree: identity pattern file applied ($pattern_file)" >&2
  while IFS= read -r pat; do
    case "$pat" in ''|'#'*) continue ;; esac
    # Malformed regex must fail loud, never silently skip.
    st=0
    printf '' | grep -E -- "$pat" >/dev/null 2>&1 || st=$?
    if [ "$st" = 2 ]; then
      echo "check-tree: malformed pattern: $pat" >&2
      [ -n "$cleanup" ] && rm -f "$cleanup"
      exit 2
    fi
    report 'identity-pattern' "$pat"
  done <"$pattern_file"
  [ -n "$cleanup" ] && rm -f "$cleanup"
else
  echo "check-tree: GENERIC-ONLY scan (no identity patterns supplied); not an identity-clean claim" >&2
fi

exit "$fail"
