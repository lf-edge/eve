#!/usr/bin/env bash
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Tests evetest-pr-images-cleanup.sh against a stub of gh that serves the
# package's versions and the pull requests from fixtures and applies the
# script's own --jq expressions to them with jq. Needs bash, jq and GNU date.
# evetest-pr-images-cleanup.yml runs it before each sweep, so a broken change
# to the script stops the sweep before it deletes anything.
#
# Usage: evetest-pr-images-cleanup-test.sh

set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/evetest-pr-images-cleanup.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/bin"
cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# gh api [--paginate] [--silent] [-X METHOD] [--jq EXPR] PATH
set -euo pipefail
[ "$1" = api ] || { echo "stub gh: only api" >&2; exit 2; }
shift
method=GET jq_expr="" path=""
while [ $# -gt 0 ]; do
    case $1 in
        --paginate|--silent) shift ;;
        -X) method=$2; shift 2 ;;
        --jq) jq_expr=$2; shift 2 ;;
        *) path=$1; shift ;;
    esac
done
fixture() {   # serves $1 through the --jq expression, or a 404 or 403
    if [ ! -e "$1" ]; then
        echo "gh: Not Found (HTTP 404)" >&2
        exit 1
    fi
    if [ "$(cat "$1")" = RATE-LIMITED ]; then
        echo "gh: API rate limit exceeded (HTTP 403)" >&2
        exit 1
    fi
    jq -r "${jq_expr:-.}" "$1"
}
case $method:$path in
    GET:users/*) echo "$STUB_OWNER_TYPE" ;;
    GET:repos/*/pulls/*) fixture "$STUB_DIR/pull-${path##*/}.json" ;;
    GET:*/versions\?per_page=100) fixture "$STUB_DIR/versions.json" ;;
    DELETE:*/versions/*)
        id=${path##*/}
        if grep -qx "$id" "$STUB_DIR/refuse" 2>/dev/null; then
            echo "gh: refused (HTTP 400)" >&2
            exit 1
        fi
        echo "$id" >> "$STUB_DIR/deleted"
        ;;
    *) echo "stub gh: unexpected $method $path" >&2; exit 2 ;;
esac
EOF
chmod +x "$work/bin/gh"

ago() { date -u -d "-$1" +%FT%TZ; }   # e.g. ago "20 days"

# The fixtures of one case, in a fresh directory.
new_case() {
    STUB_DIR="$work/case$((++case_no))"
    mkdir "$STUB_DIR"
    echo "[]" > "$STUB_DIR/versions.json"
    : > "$STUB_DIR/deleted"
}
# version <id> <pushed, e.g. "2 days"> [tag ...], newest first like the API
version() {
    local id=$1 pushed=$2
    shift 2
    jq --argjson id "$id" --arg u "$(ago "$pushed")" --args \
        '. + [{id: $id, updated_at: $u, metadata: {container: {tags: $ARGS.positional}}}]' \
        "$@" < "$STUB_DIR/versions.json" > "$STUB_DIR/v.json"
    mv "$STUB_DIR/v.json" "$STUB_DIR/versions.json"
}
# pull <number> <state> <last activity, e.g. "3 days"> [head sha]
pull() {
    jq -n --arg s "$2" --arg u "$(ago "$3")" --arg h "${4:-cafe}" \
        '{state: $s, updated_at: $u, head: {sha: $h}}' > "$STUB_DIR/pull-$1.json"
}
# pr_version <id> <pushed> <pr> <commit>: the kvm and k images of a PR build
pr_version() { version "$1" "$2" "0.0.0-pr$3-$4-kvm-amd64" "0.0.0-pr$3-$4-k-amd64"; }

failures=0
# check <name> <expected exit code> <expected deleted ids, sorted, space-separated> -- <script args>
check() {
    local name=$1 want_exit=$2 want_deleted=$3 got_exit=0 got_deleted
    shift 4
    PATH="$work/bin:$PATH" STUB_DIR="$STUB_DIR" STUB_OWNER_TYPE=${STUB_OWNER_TYPE:-Organization} \
        DRY_RUN=${DRY_RUN:-false} GH_REPO=lf-edge/eve IMAGE_REPO=${IMAGE_REPO_UNDER_TEST:-ghcr.io/lf-edge/eve-pr} \
        "$script" "$@" > "$STUB_DIR/out" 2>&1 || got_exit=$?
    got_deleted=$(sort -n "$STUB_DIR/deleted" | tr '\n' ' ' | sed 's/ $//')
    if [ "$got_exit" = "$want_exit" ] && [ "$got_deleted" = "$want_deleted" ]; then
        echo "ok   $name"
    else
        echo "FAIL $name: exit $got_exit (want $want_exit), deleted [$got_deleted] (want [$want_deleted])"
        sed 's/^/     | /' "$STUB_DIR/out"
        failures=$((failures + 1))
    fi
}
case_no=0

new_case
{
    version 19 "1 hours"                                       # untagged, young
    version 18 "3 days"                                        # untagged, old
    pr_version 17 "1 days" 7 aaaaaaa1                     # idle PR, but re-run: pushed recently
    pr_version 16 "20 days" 6 aaaaaaa1                    # PR not found, old
    pr_version 15 "2 days" 5 aaaaaaa1                     # PR not found, young
    pr_version 14 "20 days" 4 aaaaaaa1                    # lookup fails (rate limit)
    pr_version 13 "20 days" 3 aaaaaaa1                    # idle PR, old
    pr_version 12 "20 days" 2 aaaaaaa1                    # active PR, old image
    pr_version 11 "2 days" 1 aaaaaaa1                     # closed PR
    version 10 "30 days" 16.0.0-kvm-amd64                      # a foreign tag
    version 9 "30 days" 0.0.0-pr1-aaaaaaa1-kvm-amd64 latest    # a PR tag next to a foreign one
    version 8 "30 days" 0.0.0-pr1-aaaaaaa1-kvm-amd64 0.0.0-pr1-bbbbbbb2-k-amd64   # two versions
}
pull 1 closed "1 days"
pull 2 open "1 days"
pull 3 open "20 days"
echo RATE-LIMITED > "$STUB_DIR/pull-4.json"
pull 7 open "20 days"
check "sweep: closed, idle, not found, untagged; keeps active, re-run, unknown, foreign" \
    0 "11 13 16 18" -- sweep
grep -q '::warning::Could not look up PR #4' "$STUB_DIR/out" ||
    { echo "FAIL sweep: no warning for the failed lookup"; failures=$((failures + 1)); }

new_case
{
    pr_version 13 "1 hours" 7307 cccccc03
    pr_version 12 "2 hours" 73070 bbbbbb02
    pr_version 11 "3 hours" 7307 bbbbbb02
    pr_version 10 "4 hours" 7307 aaaaaa01
    pr_version 9 "5 hours" 7306 aaaaaa01
    version 15 "1 hours" 0.0.0-pr7307-cccccc03-bpftrace-amd64
    version 14 "3 hours" 0.0.0-pr7307-bbbbbb02-bpftrace-amd64
}
pull 7307 open "1 hours" cccccc03
check "superseded: the PR's other versions only" \
    0 "10 11 14" -- superseded 7307 0.0.0-pr7307-cccccc03 cccccc03
: > "$STUB_DIR/deleted"
check "superseded: nothing once the PR has moved on" \
    0 "" -- superseded 7307 0.0.0-pr7307-bbbbbb02 bbbbbb02
echo RATE-LIMITED > "$STUB_DIR/pull-7307.json"
check "superseded: nothing if the PR cannot be looked up" \
    0 "" -- superseded 7307 0.0.0-pr7307-cccccc03 cccccc03
rm "$STUB_DIR/pull-7307.json"
check "superseded: nothing if the PR does not exist" \
    0 "" -- superseded 7307 0.0.0-pr7307-cccccc03 cccccc03

new_case
{
    version 12 "1 hours"
    pr_version 11 "2 days" 1 bbbbbbb2
    pr_version 10 "3 days" 1 aaaaaaa1
}
pull 1 closed "1 days"
check "sweep: keeps the last tagged version" 0 "10" -- sweep
: > "$STUB_DIR/deleted"
DRY_RUN=true check "sweep: a dry run deletes nothing" 0 "" -- sweep

new_case
{
    version 11 "2 days"
    version 10 "3 days"
}
check "sweep: keeps the last version" 0 "10" -- sweep

new_case
{
    pr_version 11 "2 days" 1 bbbbbbb2
    pr_version 10 "3 days" 1 aaaaaaa1
    version 9 "3 days" 16.0.0-kvm-amd64
}
pull 1 closed "1 days"
echo 10 > "$STUB_DIR/refuse"
check "sweep: a refused deletion fails the run" 1 "11" -- sweep

new_case
rm "$STUB_DIR/versions.json"
check "sweep: no package yet" 0 "" -- sweep
STUB_OWNER_TYPE=User check "sweep: a user's package" 0 "" -- sweep
IMAGE_REPO_UNDER_TEST=docker.io/lfedge/eve check "an IMAGE_REPO not on ghcr.io" 2 "" -- sweep
check "superseded without the head" 2 "" -- superseded 1 0.0.0-pr1-aaaaaaa1

if [ "$failures" -gt 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
