#!/usr/bin/env bash
# Scan every *.zip under a directory (recursively) and print one tab-separated
# line per plugin, followed by verdict totals on stderr.
#
#   scan-dir.sh <dir> [scanner-binary] > results.tsv
#
# The scanner is taken from the 2nd argument, then $PLUGIN_SCANNER_BIN (the same
# variable the acode.app server uses), then this repo's release build, then PATH.
# Works with bash 3.2+ (macOS default), Linux and Termux.
set -uo pipefail   # no -e: one bad zip or jq error must not kill the whole run
dir="${1:?usage: scan-dir.sh <dir> [scanner-binary]}"
dir="${dir%/}"
[[ -d "$dir" ]] || { echo "not a directory: $dir" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "${2:-}" ]]; then
  scanner="$2"
elif [[ -n "${PLUGIN_SCANNER_BIN:-}" ]]; then
  scanner="$PLUGIN_SCANNER_BIN"
elif [[ -x "$script_dir/../target/release/plugin_scanner" ]]; then
  scanner="$script_dir/../target/release/plugin_scanner"
elif command -v plugin_scanner >/dev/null; then
  scanner="$(command -v plugin_scanner)"
else
  echo "plugin_scanner not found. Run 'cargo build --release' in the repo," >&2
  echo "or pass the binary path as the 2nd argument." >&2
  exit 2
fi
# Accept a bare command name (e.g. "plugin_scanner") as well as a path.
[[ "$scanner" == */* ]] || scanner="$(command -v "$scanner" || echo "$scanner")"
[[ -x "$scanner" ]] || { echo "not executable: $scanner" >&2; exit 2; }
echo "using scanner: $scanner" >&2
errlog="$(mktemp)"
trap 'rm -f "$errlog"' EXIT
jq_filter='[
  .verdict.recommendation,
  (.verdict.risk // "none"),
  (.verdict.complete | tostring),
  ([(.findings // [])[]
     | select(.severity == "high" or .severity == "critical")
     | .id] | unique | join(","))
] | @tsv'
printf 'file\trecommendation\trisk\tcomplete\thigh_or_critical_rules\n'
pass=0 review=0 block=0 error=0 total=0
while IFS= read -r -d '' zip; do
  total=$((total + 1))
  name="${zip#"$dir"/}"
  # </dev/null so the scanner can't swallow the file list from find.
  json="$("$scanner" scan "$zip" --json </dev/null 2>"$errlog")"
  rc=$?
  # 0 = ok, 1 = --fail-on reached (still valid JSON), 2 = unreadable/error.
  if (( rc > 1 )) || [[ -z "$json" ]]; then
    msg="$(head -c 300 "$errlog" | tr '\t\n' '  ')"
    printf '%s\terror\t-\t-\t%s\n' "$name" "${msg:-exit code $rc}"
    error=$((error + 1))
    continue
  fi
  if ! line="$(jq -r "$jq_filter" <<<"$json" 2>"$errlog")"; then
    msg="$(head -c 300 "$errlog" | tr '\t\n' '  ')"
    printf '%s\terror\t-\t-\tjq: %s\n' "$name" "$msg"
    error=$((error + 1))
    continue
  fi
  printf '%s\t%s\n' "$name" "$line"
  case "${line%%$'\t'*}" in
    pass)   pass=$((pass + 1)) ;;
    review) review=$((review + 1)) ;;
    block)  block=$((block + 1)) ;;
  esac
done < <(find "$dir" -type f -iname '*.zip' -print0 | sort -z)
if (( total == 0 )); then
  echo "no .zip files found under $dir" >&2
  exit 1
fi
echo "total=$total pass=$pass review=$review block=$block error=$error" >&2
