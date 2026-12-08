#!/usr/bin/env bash
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Deletes pull request EVE images from the container package that
# evetest-pr.yml relays them to (IMAGE_REPO, see "Registry for PR images" in
# docs/CI-CD.md). Their tags are <version>-<hv>-<arch>, where <version> is
# 0.0.0-pr<number>-<git describe> of the build, and the build's eve-bpftrace
# goes there as <version>-bpftrace-<arch>; versions with any other tag are
# never touched. The coverage builds of evetest-nightly.yml go there too,
# with the run ID as the number.
#
# Usage:
#   evetest-pr-images-cleanup.sh superseded <pr> <version> <head-sha>
#       Delete the images of pull request <pr> other than those of <version>,
#       unless the pull request's head is no longer <head-sha> (e.g. a re-run
#       of an older run). evetest-pr.yml runs this after each attempt to relay
#       <version>: by then the evetest runs of the PR's older commits have
#       been cancelled.
#   evetest-pr-images-cleanup.sh sweep
#       Delete the images of pull requests that are closed, or that have seen
#       no activity for MAX_AGE_DAYS days and were not pushed in that time
#       either (a re-run relays an image without updating the pull request),
#       and untagged images older than a day. Whatever starts an evetest run
#       (a push, a review, a /evetest comment) updates the pull request, so no
#       run is using what this deletes; a later run relays the image again. An
#       image whose number is no pull request of GH_REPO (a coverage build)
#       goes MAX_AGE_DAYS days after it was pushed. One whose pull request
#       cannot be looked up (e.g. a rate limit) is kept until a later sweep.
#
# Environment:
#   GH_TOKEN      token that may delete versions of the package (a workflow's
#                 GITHUB_TOKEN with packages: write, for the repository the
#                 package is linked to) and read pull requests
#   IMAGE_REPO    ghcr.io/<owner>/<package>, EVE_IMAGE_REPO of
#                 evetest-pr.yml
#   GH_REPO       <owner>/<repo> whose pull requests the tags name
#   MAX_AGE_DAYS  default 14 (sweep)
#   DRY_RUN       "true" to only print what would be deleted
#
# Only the relay (evetest-relay-eve-image) pushes to the package, and only
# single-platform images, so an untagged version is never part of a
# multi-platform image. The last tagged version of the package, and its last
# version, are never deleted: GitHub refuses to delete the last version, and
# deleting the package instead would lose its settings (public, the
# repository's access), which a new push does not restore.

set -euo pipefail

MAX_AGE_DAYS=${MAX_AGE_DAYS:-14}
DRY_RUN=${DRY_RUN:-false}
if ! [[ ${IMAGE_REPO:-} =~ ^ghcr\.io/([^/]+)/([^/]+)$ ]]; then
    echo "IMAGE_REPO must be ghcr.io/<owner>/<package>: ${IMAGE_REPO:-}" >&2
    exit 2
fi
OWNER=${BASH_REMATCH[1]}
PACKAGE=${BASH_REMATCH[2]}

# <version>-<hv or bpftrace>-<arch>: the version in BASH_REMATCH[1], the PR in [2]
TAG_RE='^(0\.0\.0-pr([0-9]+)-[0-9A-Za-z._-]+)-(kvm|k|xen|bpftrace)-(amd64|arm64|riscv64)$'

usage() {
    sed -n '/^# Usage:/,/^# Environment:/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2
    exit 2
}

mode=${1:-}
case $mode in
    superseded)
        [ $# -eq 4 ] || usage
        keep_pr=$2
        keep_version=$3
        head_sha=$4
        [[ $keep_pr =~ ^[0-9]+$ ]] || { echo "bad PR number: $keep_pr" >&2; exit 2; }
        ;;
    sweep)
        [ $# -eq 1 ] || usage
        ;;
    *) usage ;;
esac
: "${GH_REPO:?}"

err=$(mktemp)
trap 'rm -f "$err"' EXIT
gh_err() { tr '\n' ' ' < "$err"; }

if [ "$mode" = superseded ]; then
    if ! pr_head=$(gh api "repos/$GH_REPO/pulls/$keep_pr" --jq .head.sha </dev/null 2>"$err"); then
        echo "::warning::Could not look up PR #$keep_pr; deleting nothing: $(gh_err)"
        exit 0
    fi
    if [ "$pr_head" != "$head_sha" ]; then
        echo "PR #$keep_pr has moved on from $head_sha to $pr_head; deleting nothing."
        exit 0
    fi
fi

owner_type=$(gh api "users/$OWNER" --jq .type </dev/null)
case $owner_type in
    Organization) base="orgs/$OWNER/packages/container/$PACKAGE" ;;
    User) base="users/$OWNER/packages/container/$PACKAGE" ;;
    *) echo "unexpected owner type of $OWNER: $owner_type" >&2; exit 1 ;;
esac

# One line per version, newest first: <id> <updated_at> <tag,tag,...>
if ! versions=$(gh api --paginate "$base/versions?per_page=100" --jq \
        '.[] | "\(.id) \(.updated_at) \(.metadata.container.tags // [] | join(","))"' \
        </dev/null 2>"$err"); then
    if grep -q 'HTTP 404' "$err"; then
        echo "::warning::No package $OWNER/$PACKAGE: no relay has created it yet, or this token cannot see it. Nothing to do."
        exit 0
    fi
    cat "$err" >&2
    exit 1
fi
total=$(grep -c . <<< "$versions" || true)

now=$(date +%s)
max_age=$(( MAX_AGE_DAYS * 86400 ))

# "<state> <last activity, in seconds since the epoch>", "notfound" (no pull
# request of GH_REPO has the number) or "error" (the lookup failed)
declare -A pr_info
lookup_pr() {
    local pr=$1 out="" state updated
    [ -z "${pr_info[$pr]+set}" ] || return 0
    : > "$err"
    if out=$(gh api "repos/$GH_REPO/pulls/$pr" --jq '"\(.state) \(.updated_at)"' </dev/null 2>"$err") &&
            read -r state updated <<< "$out" && [ -n "$updated" ] &&
            updated=$(date -d "$updated" +%s 2>/dev/null); then
        pr_info[$pr]="$state $updated"
    elif grep -q 'HTTP 404' "$err"; then
        pr_info[$pr]=notfound
    else
        echo "::warning::Could not look up PR #$pr; keeping its images: $(gh_err)$out"
        pr_info[$pr]=error
    fi
}

# "<id> <reason>", newest first; tagged and untagged apart for the guard below
tagged_deletions=()
untagged_deletions=()
tagged=0
while read -r id updated tags; do
    [ -n "$id" ] || continue
    pushed=$(date -d "$updated" +%s)
    if [ -z "$tags" ]; then
        # A tag pushed again leaves its old image untagged.
        if [ "$mode" = sweep ] && [ $(( now - pushed )) -gt 86400 ]; then
            untagged_deletions+=("$id untagged since $updated")
        fi
        continue
    fi
    tagged=$(( tagged + 1 ))
    # The PR and version of the image, if every tag is a PR image tag of the
    # same version; anything else is left alone.
    version=""
    for tag in ${tags//,/ }; do
        if ! [[ $tag =~ $TAG_RE ]] || [[ -n $version && $version != "${BASH_REMATCH[1]}" ]]; then
            version=""
            break
        fi
        version=${BASH_REMATCH[1]}
        pr=${BASH_REMATCH[2]}
    done
    [ -n "$version" ] || continue

    reason=""
    case $mode in
        superseded)
            if [ "$pr" = "$keep_pr" ] && [ "$version" != "$keep_version" ]; then
                reason="superseded by $keep_version"
            fi
            ;;
        sweep)
            lookup_pr "$pr"
            case ${pr_info[$pr]} in
                error) ;;
                notfound)
                    if [ $(( now - pushed )) -ge "$max_age" ]; then
                        reason="PR #$pr not found, pushed $updated"
                    fi
                    ;;
                closed\ *) reason="PR #$pr is closed" ;;
                *)
                    pr_updated=${pr_info[$pr]#* }
                    if [ $(( now - (pr_updated > pushed ? pr_updated : pushed) )) -ge "$max_age" ]; then
                        reason="PR #$pr idle since $(date -u -d "@$pr_updated" +%FT%TZ), pushed $updated"
                    fi
                    ;;
            esac
            ;;
    esac
    [ -z "$reason" ] || tagged_deletions+=("$id $tags: $reason")
done <<< "$versions"

# Keep the newest of the versions to be deleted if they are all the tagged
# ones, or all versions.
if [ "$tagged" -gt 0 ] && [ "${#tagged_deletions[@]}" -ge "$tagged" ]; then
    echo "Keeping ${tagged_deletions[0]%% *}: the package's last tagged version."
    tagged_deletions=("${tagged_deletions[@]:1}")
elif [ "${#untagged_deletions[@]}" -gt 0 ] && [ "${#untagged_deletions[@]}" -ge "$total" ]; then
    echo "Keeping ${untagged_deletions[0]%% *}: the package's last version."
    untagged_deletions=("${untagged_deletions[@]:1}")
fi

failed=0
deletions=("${tagged_deletions[@]}" "${untagged_deletions[@]}")
for entry in "${deletions[@]}"; do
    id=${entry%% *}
    if [ "$DRY_RUN" = true ]; then
        echo "Would delete $entry"
    elif gh api --silent -X DELETE "$base/versions/$id" </dev/null; then
        echo "Deleted $entry"
    else
        echo "::warning::Could not delete $entry"
        failed=1
    fi
done
[ "${#deletions[@]}" -gt 0 ] || echo "Nothing to delete."
exit "$failed"
