#!/bin/bash
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# previous.sh <file>: fetches to <file> the job summary of the latest earlier
# evetest-triage run that posted a complete failure report of $BRANCH to Slack.
# Leaves no file if there is none, e.g. once its artifact has expired.

set -eo pipefail

OUT="$1"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

RUNS=$(gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/evetest-triage.yml/runs?status=completed&per_page=30" \
    --jq '.workflow_runs[] | select(.event == "schedule" or .event == "workflow_dispatch") | .id') \
    || { echo "::warning::cannot list earlier triage runs"; exit 0; }
for id in $RUNS; do
    [ "$id" != "$GITHUB_RUN_ID" ] || continue
    gh run download "$id" -R "$GITHUB_REPOSITORY" -n evetest-triage -D "$TMP/$id" || continue
    [ -e "$TMP/$id/posted" ] || continue
    SUMMARY="$TMP/$id/summary.md"
    [[ "$(head -n 1 "$SUMMARY")" == "## Evetest triage: ${BRANCH}, "* ]] || continue
    ! grep -q '^\*\*Evetest weekly triage: .*(incomplete)\*\*' "$SUMMARY" || continue
    cp "$SUMMARY" "$OUT"
    echo "Comparing with the report of run $id."
    exit 0
done
echo "::warning::no earlier report of ${BRANCH}; no bug will be tagged new"
