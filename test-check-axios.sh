#!/usr/bin/env bash
#
# test-check-axios.sh - Tests for check-axios.sh
#
# Usage: bash test-check-axios.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CHECK_SCRIPT="${SCRIPT_DIR}/check-axios.sh"
PASS=0 FAIL=0 TOTAL=0

TEST_TMPBASE="${SCRIPT_DIR}/.test-tmp"
rm -rf "$TEST_TMPBASE"
mkdir -p "$TEST_TMPBASE"
trap 'rm -rf "$TEST_TMPBASE"' EXIT

make_tmpdir() { mktemp -d "${TEST_TMPBASE}/test.XXXXXX"; }
strip_ansi() { sed 's/\x1b\[[0-9;]*m//g'; }

run_check() {
  OUTPUT="$(bash "$CHECK_SCRIPT" "$@" 2>&1 | strip_ansi)"
  EXIT_CODE=$?
}

assert_exit() {
  [[ "$EXIT_CODE" -eq "$1" ]] && return 0
  echo "    FAIL: expected exit $1, got $EXIT_CODE"
  return 1
}

assert_contains() {
  [[ "$OUTPUT" == *"$1"* ]] && return 0
  echo "    FAIL: output missing '$1'"
  echo "    OUTPUT: $OUTPUT"
  return 1
}

run_test() {
  local name="$1"; shift
  TOTAL=$((TOTAL + 1))
  echo -n "  $name ... "
  if "$@"; then
    echo "PASS"
    PASS=$((PASS + 1))
  else
    echo ""
    FAIL=$((FAIL + 1))
  fi
}

# --- node_modules detection ---

test_safe_axios() {
  local d; d="$(make_tmpdir)"
  mkdir -p "$d/node_modules/axios"
  echo '{"version":"1.14.0"}' > "$d/node_modules/axios/package.json"
  run_check "$d"
  assert_exit 0 && assert_contains "Safe axios@1.14.0"
}

test_compromised_1_14_1() {
  local d; d="$(make_tmpdir)"
  mkdir -p "$d/node_modules/axios"
  echo '{"version":"1.14.1"}' > "$d/node_modules/axios/package.json"
  run_check "$d"
  assert_exit 1 && assert_contains "COMPROMISED axios@1.14.1" \
    && assert_contains "no direct evidence the dropper ran"
}

test_compromised_0_30_4() {
  local d; d="$(make_tmpdir)"
  mkdir -p "$d/node_modules/axios"
  echo '{"version":"0.30.4"}' > "$d/node_modules/axios/package.json"
  run_check "$d"
  assert_exit 1 && assert_contains "COMPROMISED axios@0.30.4"
}

test_plain_crypto_js() {
  local d; d="$(make_tmpdir)"
  mkdir -p "$d/node_modules/plain-crypto-js"
  run_check "$d"
  assert_exit 1 && assert_contains "CRITICAL" \
    && assert_contains "SYSTEM COMPROMISED - DROPPER EXECUTED"
}

test_no_axios() {
  local d; d="$(make_tmpdir)"
  run_check "$d"
  assert_exit 0 && assert_contains "No signs of the axios compromise detected"
}

test_nested_monorepo() {
  local d; d="$(make_tmpdir)"
  mkdir -p "$d/packages/app/node_modules/axios"
  echo '{"version":"1.14.1"}' > "$d/packages/app/node_modules/axios/package.json"
  run_check "$d"
  assert_exit 1 && assert_contains "COMPROMISED"
}

# --- Lockfile detection ---

test_npm_v2_lockfile_bad() {
  local d; d="$(make_tmpdir)"
  cat > "$d/package-lock.json" <<'LOCK'
{
  "packages": {
    "node_modules/axios": {
      "version": "1.14.1"
    }
  }
}
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "Compromised axios@1.14.1 referenced in"
}

test_npm_v1_lockfile_bad() {
  local d; d="$(make_tmpdir)"
  cat > "$d/package-lock.json" <<'LOCK'
{
  "dependencies": {
    "axios": {
      "version": "0.30.4"
    }
  }
}
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "Compromised axios@0.30.4 referenced in"
}

test_npm_lockfile_safe() {
  local d; d="$(make_tmpdir)"
  cat > "$d/package-lock.json" <<'LOCK'
{
  "packages": {
    "node_modules/axios": {
      "version": "1.14.0"
    }
  }
}
LOCK
  run_check "$d"
  assert_exit 0 && assert_contains "No signs"
}

test_npm_lockfile_plain_crypto_js() {
  local d; d="$(make_tmpdir)"
  cat > "$d/package-lock.json" <<'LOCK'
{
  "packages": {
    "node_modules/plain-crypto-js": {
      "version": "4.2.1"
    }
  }
}
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "CRITICAL" && assert_contains "dropper likely ran"
}

test_yarn_lock_bad() {
  local d; d="$(make_tmpdir)"
  cat > "$d/yarn.lock" <<'LOCK'
axios@^1.14.0:
  version "1.14.1"
  resolved "https://registry.yarnpkg.com/axios/-/axios-1.14.1.tgz"
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "Compromised axios version referenced in"
}

test_yarn_lock_plain_crypto_js() {
  local d; d="$(make_tmpdir)"
  cat > "$d/yarn.lock" <<'LOCK'
plain-crypto-js@^4.2.1:
  version "4.2.1"
  resolved "https://registry.yarnpkg.com/plain-crypto-js/-/plain-crypto-js-4.2.1.tgz"
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "CRITICAL"
}

test_pnpm_lock_bad() {
  local d; d="$(make_tmpdir)"
  cat > "$d/pnpm-lock.yaml" <<'LOCK'
dependencies:
  axios:
    specifier: ^1.14.0
    version: 1.14.1

packages:
  /axios@1.14.1:
    resolution: {integrity: sha512-fake}
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "Compromised axios version referenced in"
}

test_pnpm_lock_plain_crypto_js() {
  local d; d="$(make_tmpdir)"
  cat > "$d/pnpm-lock.yaml" <<'LOCK'
dependencies:
  plain-crypto-js:
    specifier: ^4.2.1
    version: 4.2.1
LOCK
  run_check "$d"
  assert_exit 1 && assert_contains "CRITICAL"
}

# --- Lockfile false-positive regressions ---

test_yarn_lock_no_fp_version_suffix() {
  local d; d="$(make_tmpdir)"
  cat > "$d/yarn.lock" <<'LOCK'
axios@^1.14.0:
  version "1.14.10"
  resolved "https://registry.yarnpkg.com/axios/-/axios-1.14.10.tgz"
LOCK
  run_check "$d"
  assert_exit 0 && assert_contains "No signs"
}

test_pnpm_lock_no_fp_version_suffix() {
  local d; d="$(make_tmpdir)"
  cat > "$d/pnpm-lock.yaml" <<'LOCK'
dependencies:
  axios:
    specifier: ^1.14.0
    version: 1.14.10

packages:
  /axios@1.14.10:
    resolution: {integrity: sha512-fake}
LOCK
  run_check "$d"
  assert_exit 0 && assert_contains "No signs"
}

test_npm_v2_no_fp_axios_substring() {
  local d; d="$(make_tmpdir)"
  cat > "$d/package-lock.json" <<'LOCK'
{
  "packages": {
    "node_modules/axios-retry": {
      "version": "1.14.1"
    }
  }
}
LOCK
  run_check "$d"
  assert_exit 0 && assert_contains "No signs"
}

test_sha1_not_repeated_per_dir() {
  local d1; d1="$(make_tmpdir)"
  local d2; d2="$(make_tmpdir)"
  run_check "$d1" "$d2"
  local count
  count="$(echo "$OUTPUT" | grep -c 'Checking npm cache' || true)"
  [[ "$count" -le 1 ]] && return 0
  echo "    FAIL: 'Checking npm cache' printed $count times, expected at most 1"
  return 1
}

# --- CLI argument handling ---

test_nonexistent_dir() {
  run_check "/nonexistent/path/that/does/not/exist"
  assert_exit 0 && assert_contains "Skipping non-directory"
}

test_multiple_dirs() {
  local clean; clean="$(make_tmpdir)"
  local bad; bad="$(make_tmpdir)"
  mkdir -p "$bad/node_modules/axios"
  echo '{"version":"1.14.1"}' > "$bad/node_modules/axios/package.json"
  run_check "$clean" "$bad"
  assert_exit 1 && assert_contains "COMPROMISED"
}

test_no_args_defaults_to_cwd() {
  local d; d="$(make_tmpdir)"
  OUTPUT="$(cd "$d" && bash "$CHECK_SCRIPT" 2>&1 | strip_ansi)"
  EXIT_CODE=$?
  assert_exit 0
}

# --- Run all ---

echo ""
echo "=== check-axios.sh test suite ==="
echo ""

echo "node_modules detection"
run_test "safe axios version"        test_safe_axios
run_test "compromised axios@1.14.1"  test_compromised_1_14_1
run_test "compromised axios@0.30.4"  test_compromised_0_30_4
run_test "plain-crypto-js present"   test_plain_crypto_js
run_test "no axios at all"           test_no_axios
run_test "nested monorepo"           test_nested_monorepo
echo ""

echo "Lockfile detection"
run_test "npm v2 lockfile bad"       test_npm_v2_lockfile_bad
run_test "npm v1 lockfile bad"       test_npm_v1_lockfile_bad
run_test "npm lockfile safe"         test_npm_lockfile_safe
run_test "npm lockfile plain-crypto" test_npm_lockfile_plain_crypto_js
run_test "yarn.lock bad version"     test_yarn_lock_bad
run_test "yarn.lock plain-crypto-js" test_yarn_lock_plain_crypto_js
run_test "pnpm-lock.yaml bad"        test_pnpm_lock_bad
run_test "pnpm-lock plain-crypto-js" test_pnpm_lock_plain_crypto_js
echo ""

echo "Lockfile false-positive regressions"
run_test "yarn 1.14.10 no FP"       test_yarn_lock_no_fp_version_suffix
run_test "pnpm 1.14.10 no FP"       test_pnpm_lock_no_fp_version_suffix
run_test "npm axios-retry no FP"    test_npm_v2_no_fp_axios_substring
run_test "sha1 not repeated per dir" test_sha1_not_repeated_per_dir
echo ""

echo "CLI argument handling"
run_test "non-existent directory"    test_nonexistent_dir
run_test "multiple directory args"   test_multiple_dirs
run_test "no args (defaults to .)"   test_no_args_defaults_to_cwd
echo ""

echo "=== Results: $PASS passed, $FAIL failed, $TOTAL total ==="
echo ""
[[ "$FAIL" -eq 0 ]]
