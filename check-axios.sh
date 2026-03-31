#!/usr/bin/env bash
#
# check-axios.sh - Detect compromised axios versions (1.14.1 / 0.30.4)
#
# Usage:
#   ./check-axios.sh [directory ...]
#
# If no directories are given, scans the current directory.

set -euo pipefail

# Colors are important
RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
BOLD='\033[1m'
RESET='\033[0m'

FOUND_ISSUES=0
DROPPER_RAN=0

warn() {
  echo -e "${RED}${BOLD}[!]${RESET} $1"
  FOUND_ISSUES=1
}

critical() {
  echo -e "${RED}${BOLD}[!!!] CRITICAL: $1${RESET}"
  FOUND_ISSUES=1
  DROPPER_RAN=1
}

info() {
  echo -e "${YELLOW}[*]${RESET} $1"
}

ok() {
  echo -e "${GREEN}[+]${RESET} $1"
}

# --- Version extraction (jq with grep/awk fallback) ---

HAS_JQ=0
if command -v jq &>/dev/null; then
  HAS_JQ=1
fi

extract_version() {
  local file="$1"
  if [[ "$HAS_JQ" -eq 1 ]]; then
    jq -r '.version // "unknown"' "$file" 2>/dev/null || echo "unknown"
  else
    grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" 2>/dev/null \
      | head -1 \
      | sed 's/.*"version"[[:space:]]*:[[:space:]]*"//;s/".*//' \
      || echo "unknown"
  fi
}

# --- Per-file processing functions ---

process_axios_pkg() {
  local pkg_json="$1"
  local axios_dir
  axios_dir="$(dirname "$pkg_json")"
  local version
  version="$(extract_version "$pkg_json")"

  if [[ "$version" == "1.14.1" || "$version" == "0.30.4" ]]; then
    warn "COMPROMISED axios@${version} found at: ${axios_dir}"
  else
    ok "Safe axios@${version} at: ${axios_dir}"
  fi
}

process_plain_crypto() {
  local pcs_dir="$1"
  critical "Malicious 'plain-crypto-js' found at: ${pcs_dir}"
  critical "This package is not a legitimate axios dependency -- the RAT dropper already ran on this machine."
}

process_npm_lockfile() {
  local lockfile="$1"

  for bad_ver in "1.14.1" "0.30.4"; do
    if [[ "$HAS_JQ" -eq 1 ]]; then
      if jq -e --arg ver "$bad_ver" '
        (.packages // {} | to_entries[] | select(.key == "axios" or (.key | endswith("/axios"))) | select(.value.version == $ver)) //
        (.dependencies // {} | .axios // empty | select(.version == $ver))
      ' "$lockfile" &>/dev/null; then
        warn "Compromised axios@${bad_ver} referenced in: ${lockfile}"
      fi
    else
      # awk fallback: parse JSON to find axios entries with exact version match
      if awk -v bad_ver="$bad_ver" '
        BEGIN { found = 0 }
        /"node_modules\/axios"[[:space:]]*:/ || /"axios"[[:space:]]*:/ {
          in_axios = 1
          next
        }
        in_axios && /"version"/ {
          gsub(/.*"version"[[:space:]]*:[[:space:]]*"/, "")
          gsub(/".*/, "")
          if ($0 == bad_ver) { found = 1; exit }
          in_axios = 0
        }
        in_axios && /^    \}/ { in_axios = 0 }
        END { exit !found }
      ' "$lockfile" 2>/dev/null; then
        warn "Compromised axios@${bad_ver} referenced in: ${lockfile}"
      fi
    fi
  done

  if grep -q 'plain-crypto-js' "$lockfile" 2>/dev/null; then
    critical "Malicious 'plain-crypto-js' referenced in: ${lockfile} -- dropper likely ran."
  fi
}

process_yarn_lock() {
  local lockfile="$1"

  if awk '
    /^"?axios@/ { in_axios=1; next }
    /^[^ ]/ && !/^"?axios@/ { in_axios=0 }
    in_axios && /version "1\.14\.1"/ { found=1; exit }
    in_axios && /version "0\.30\.4"/ { found=1; exit }
    END { exit !found }
  ' "$lockfile" 2>/dev/null; then
    warn "Compromised axios version referenced in: ${lockfile}"
  fi
  if grep -q 'plain-crypto-js' "$lockfile" 2>/dev/null; then
    critical "Malicious 'plain-crypto-js' referenced in: ${lockfile} -- dropper likely ran."
  fi
}

process_pnpm_lock() {
  local lockfile="$1"

  if grep -qE 'axios@1\.14\.1([^0-9]|$)|axios@0\.30\.4([^0-9]|$)|axios/1\.14\.1([^0-9]|$)|axios/0\.30\.4([^0-9]|$)' "$lockfile" 2>/dev/null; then
    warn "Compromised axios version referenced in: ${lockfile}"
  fi
  if grep -q 'plain-crypto-js' "$lockfile" 2>/dev/null; then
    critical "Malicious 'plain-crypto-js' referenced in: ${lockfile} -- dropper likely ran."
  fi
}

# --- Consolidated single-pass directory scanner ---

scan_directory() {
  local search_dir="$1"
  info "Scanning: ${search_dir}"

  while IFS= read -r -d '' filepath; do
    case "$filepath" in
      */node_modules/axios/package.json) process_axios_pkg "$filepath" ;;
      */node_modules/plain-crypto-js)    process_plain_crypto "$filepath" ;;
      */package-lock.json)               process_npm_lockfile "$filepath" ;;
      */yarn.lock)                       process_yarn_lock "$filepath" ;;
      */pnpm-lock.yaml)                  process_pnpm_lock "$filepath" ;;
    esac
  done < <(
    find "$search_dir" \
      \( -path '*/node_modules/axios/package.json' -type f \
        -o -path '*/node_modules/plain-crypto-js' -type d \
        -o \( \( -name 'package-lock.json' -o -name 'yarn.lock' -o -name 'pnpm-lock.yaml' \) \
              -not -path '*/node_modules/*' -type f \) \
      \) -print0 2>/dev/null
  )
}

# --- Check for SHA1 matches of known-bad tarballs ---
check_sha1() {
  local npm_cache
  npm_cache="$(npm config get cache 2>/dev/null || echo "$HOME/.npm")"
  if [[ -d "$npm_cache/_cacache" ]]; then
    info "Checking npm cache at: ${npm_cache}"
    local hash pkg sha_path
    for hash_pkg in \
      "2553649f2322049666871cea80a5d0d6adc700ca axios@1.14.1" \
      "d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71 axios@0.30.4" \
      "07d889e2dadce6f3910dcbc253317d28ca61c766 plain-crypto-js@4.2.1"; do
      hash="${hash_pkg%% *}"
      pkg="${hash_pkg#* }"
      sha_path="${npm_cache}/_cacache/content-v2/sha1/${hash:0:2}/${hash:2:2}/${hash:4}"
      if [[ -f "$sha_path" ]]; then
        warn "Cached compromised tarball for ${pkg} found in npm cache: ${sha_path}"
      fi
    done
  fi
}

# --- Check for RAT artifacts on the local system ---
check_rat_artifacts() {
  info "Checking for RAT payload artifacts on this system..."

  local platform
  platform="$(uname -s)"

  case "$platform" in
    Darwin)
      for macos_rat in "/Library/Caches/com.apple.act.mond" "$HOME/Library/Caches/com.apple.act.mond"; do
        if [[ -f "$macos_rat" ]]; then
          critical "RAT payload found: ${macos_rat}"
        fi
      done
      ;;
    Linux)
      if [[ -f "/tmp/ld.py" ]]; then
        critical "RAT payload found: /tmp/ld.py"
      fi
      ;;
    MINGW*|MSYS*|CYGWIN*)
      local progdata="${PROGRAMDATA:-C:\\ProgramData}"
      local temp="${TEMP:-C:\\Users\\$USERNAME\\AppData\\Local\\Temp}"
      for artifact in "$progdata/wt.exe" "$temp/6202033.vbs" "$temp/6202033.ps1"; do
        if [[ -f "$artifact" ]]; then
          critical "RAT payload found: ${artifact}"
        fi
      done
      ;;
  esac
}

# --- Main ---
echo ""
echo -e "${BOLD}=== Axios Compromise Detector ===${RESET}"
echo -e "Checks for malicious axios@1.14.1, axios@0.30.4, and plain-crypto-js"
echo ""

SEARCH_DIRS=("${@:-.}")

for dir in "${SEARCH_DIRS[@]}"; do
  if [[ ! -d "$dir" ]]; then
    info "Skipping non-directory: ${dir}"
    continue
  fi
  dir="$(cd "$dir" && pwd)" || { info "Cannot access: ${dir}"; continue; }
  scan_directory "$dir"
done

check_sha1
check_rat_artifacts

echo ""
if [[ "$FOUND_ISSUES" -eq 0 ]]; then
  ok "No signs of the axios compromise detected."
elif [[ "$DROPPER_RAN" -eq 1 ]]; then
  echo ""
  echo -e "${RED}${BOLD}=== SYSTEM COMPROMISED - DROPPER EXECUTED ===${RESET}"
  echo ""
  echo "  Evidence indicates the malicious postinstall script already ran."
  echo "  The presence of plain-crypto-js or RAT artifacts confirms execution."
  echo ""
  echo "  Immediate actions:"
  echo "    1. Assume this machine is compromised. Isolate it from the network."
  echo "    2. Rotate ALL credentials, tokens, and keys accessible from this machine."
  echo "    3. Check for RAT payloads:"
  echo "       - macOS: /Library/Caches/com.apple.act.mond"
  echo "       - Linux: /tmp/ld.py"
  echo "       - Windows: %PROGRAMDATA%\wt.exe, %TEMP%\6202033.vbs, %TEMP%\6202033.ps1"
  echo "    4. Audit outbound connections to sfrclak.com / 142.11.206.73"
  echo "    5. Remove compromised packages and clear npm cache."
  echo "    6. Consider reimaging the machine."
else
  echo ""
  warn "Compromised axios version detected, but no direct evidence the dropper ran."
  echo ""
  echo "  Recommended actions:"
  echo "    1. Remove compromised axios: npm install axios@1.14.0 (or 0.30.3)"
  echo "    2. Delete node_modules and reinstall: rm -rf node_modules && npm install"
  echo "    3. Clear npm cache: npm cache clean --force"
  echo "    4. Check whether plain-crypto-js was installed and cleaned up (the dropper"
  echo "       deletes itself after execution). If unsure, treat as compromised."
fi

exit $FOUND_ISSUES
