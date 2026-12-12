#!/bin/bash
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# team.sh: writes the team from $TEAM_JSON (the EVETEST_TRIAGE_TEAM repository
# variable) to $PRIVATE/team.json, with the Slack member IDs, and only the
# GitHub logins to $DATA/team.json, for Claude. Exports TEAM to the next steps.

set -eo pipefail

TEAM="$PRIVATE/team.json"
echo "TEAM=$TEAM" >> "$GITHUB_ENV"
if [ -z "$TEAM_JSON" ]; then
    echo "::warning::EVETEST_TRIAGE_TEAM is not set; nobody will be tagged"
    TEAM_JSON='{"members": []}'
fi
printf '%s' "$TEAM_JSON" > "$TEAM"
if ! jq -e '.members | arrays | all(.github | type == "string")' "$TEAM" >/dev/null 2>&1; then
    echo "::error::EVETEST_TRIAGE_TEAM is not of the form {\"members\": [{\"github\": ..., \"slack\": ...}]}"
    exit 1
fi
jq '{members: [.members[] | {github}]}' "$TEAM" > "$DATA/team.json"
