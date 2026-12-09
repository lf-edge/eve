#!/usr/bin/env bash
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Tests branch-config.sh: local files, and a branch read through a stub of gh
# that serves the file, a 404 or another error. Needs bash, yq (mikefarah, v4)
# and jq. branch-config-check.yml runs it on the pull requests that change the
# script or the settings.
#
# Usage: branch-config-test.sh

set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/branch-config.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/bin" "$work/branches"
cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# gh api -H <header> repos/<repo>/contents/.github/branch-config.yml?ref=<branch>
set -euo pipefail
args="$*"
branch=${args##*ref=}
case $branch in
    unreachable) echo "gh: Forbidden (HTTP 403)" >&2; exit 1 ;;
esac
if [ -e "$STUB_BRANCHES/$branch" ]; then
    cat "$STUB_BRANCHES/$branch"
else
    echo "gh: Not Found (HTTP 404)" >&2
    exit 1
fi
EOF
chmod +x "$work/bin/gh"

failures=0
# check <name> <expected exit code> <expected stdout> <expected stderr pattern> -- <args>
# An empty pattern expects no stderr at all.
check() {
    local name=$1 want_rc=$2 want_out=$3 want_err=$4 rc=0
    shift 5
    PATH="$work/bin:$PATH" STUB_BRANCHES="$work/branches" GH_REPO=lf-edge/eve \
        GITHUB_ACTIONS=false "$script" "$@" >"$work/out" 2>"$work/err" || rc=$?
    if [ "$rc" != "$want_rc" ] || [ "$(cat "$work/out")" != "$want_out" ] \
            || { [ -z "$want_err" ] && [ -s "$work/err" ]; } \
            || { [ -n "$want_err" ] && ! grep -qE -- "$want_err" "$work/err"; }; then
        echo "FAIL: $name: exit $rc, stdout '$(cat "$work/out")', stderr '$(cat "$work/err")'"
        failures=$((failures + 1))
    else
        echo "ok: $name"
    fi
}
file() {   # file <name> <content>: a local settings file
    printf '%b' "$2" > "$work/$1"
    echo "$work/$1"
}

both='{"evetest":{"hypervisors":["kvm","k"]}}'
kvm='{"evetest":{"hypervisors":["kvm"]}}'

check "kvm and k" 0 "$both" '' -- --file "$(file both '# comment\nevetest:\n  hypervisors: [kvm, k]\n')"
check "kvm only, block list" 0 "$kvm" '' -- --file "$(file kvm 'evetest:\n  hypervisors:\n    - kvm\n')"
check "duplicates dropped, order kept" 0 '{"evetest":{"hypervisors":["k","kvm"]}}' '' \
    -- --file "$(file dup 'evetest:\n  hypervisors: [k, kvm, k]\n')"
check "missing file: defaults" 0 "$kvm" '^warning: There is no .*; using the defaults' -- --file "$work/none"
check "empty file: defaults" 0 "$kvm" '' -- --file "$(file empty '')"
check "comments only: defaults" 0 "$kvm" '' -- --file "$(file comments '# nothing yet\n')"
check "evetest without hypervisors: defaults" 0 "$kvm" '' -- --file "$(file nohv 'evetest: {}\n')"
check "unknown section" 1 "" 'unknown setting\(s\) evetset in the file' \
    -- --file "$(file typo1 'evetset:\n  hypervisors: [kvm]\n')"
check "unknown evetest setting" 1 "" 'unknown setting\(s\) hypervisor in evetest' \
    -- --file "$(file typo2 'evetest:\n  hypervisor: [kvm]\n')"
check "unknown flavor" 1 "" 'unknown EVE flavor "bpftrace"' \
    -- --file "$(file bpf 'evetest:\n  hypervisors: [kvm, bpftrace]\n')"
check "misspelled flavor" 1 "" 'unknown EVE flavor "kmv"' -- --file "$(file kmv 'evetest:\n  hypervisors: [kmv]\n')"
check "flavor that is no string" 1 "" 'unknown EVE flavor 1' -- --file "$(file num 'evetest:\n  hypervisors: [1]\n')"
check "empty list" 1 "" 'must be a non-empty list' -- --file "$(file emptylist 'evetest:\n  hypervisors: []\n')"
check "scalar for a list" 1 "" 'must be a non-empty list' -- --file "$(file scalar 'evetest:\n  hypervisors: kvm\n')"
check "evetest no mapping" 1 "" 'evetest must be a mapping' -- --file "$(file evlist 'evetest: [kvm]\n')"
check "file no mapping" 1 "" 'must be a mapping of settings' -- --file "$(file list '- kvm\n')"
check "invalid YAML" 1 "" 'is not valid YAML' -- --file "$(file bad 'evetest: [kvm\n')"

cp "$work/both" "$work/branches/master"
check "branch: read through the API" 0 "$both" '' -- --ref master
check "branch without the file: defaults" 0 "$kvm" '^warning: There is no .github/branch-config.yml of branch 13.4-stable' \
    -- --ref 13.4-stable
check "branch not readable" 1 "" 'Could not read .github/branch-config.yml of branch unreachable' -- --ref unreachable
check "no arguments" 2 "" '^usage:' --
check "unknown option" 2 "" '^usage:' -- --branch master

if [ "$failures" -gt 0 ]; then
    echo "$failures test(s) failed"
    exit 1
fi
echo "all tests passed"
