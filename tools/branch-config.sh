#!/usr/bin/env bash
# Copyright (c) 2026 Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Reads the CI settings of a branch from its .github/branch-config.yml and
# prints them as one line of JSON, with the defaults below for whatever the
# file leaves out. The workflows that run from master for the pull requests
# into every branch (pr-gate.yml, evetest-pr.yml) read the settings of the
# pull request's base branch with it. The schema is master's: it must accept
# every setting that the file of a maintained branch sets.
#
# Settings:
#   evetest.hypervisors  The EVE flavors (the <hv> of eve-<hv>-<arch>-<platform>)
#                        that the branch's evetest suites test: a list of kvm
#                        and k. PR Gate waits for their builds, and evetest-pr.yml
#                        copies their images to the registry the brokers pull
#                        from; a flavor left out has no image for its tests.
#                        Default: [kvm].
#
# A missing file gives the defaults, with a warning. Anything else that does
# not fit the schema (not YAML, an unknown setting, an unknown flavor, an empty
# list) is an error. Messages are GitHub workflow commands when run in
# GitHub Actions. Needs yq (mikefarah, v4) and jq; --ref also needs gh, with
# GH_TOKEN and GH_REPO set.
#
# Usage:
#   branch-config.sh --ref <branch>   the file of <branch> in GH_REPO
#   branch-config.sh --file <path>    a local file

set -euo pipefail

CONFIG=.github/branch-config.yml
DEFAULTS='{"evetest": {"hypervisors": ["kvm"]}}'
FLAVORS='["kvm", "k"]'

annotate() {   # annotate <warning|error> <message>
    if [ "${GITHUB_ACTIONS:-}" = true ]; then
        echo "::$1::$2" >&2
    else
        echo "$1: $2" >&2
    fi
}

usage() {
    echo "usage: $0 --ref <branch> | --file <path>" >&2
    exit 2
}

[ $# -eq 2 ] || usage
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
file=$work/branch-config.yml

case $1 in
    --ref)
        where="$CONFIG of branch $2"
        if ! gh api -H 'Accept: application/vnd.github.raw' \
                "repos/${GH_REPO:?GH_REPO is not set}/contents/$CONFIG?ref=$2" \
                >"$file" 2>"$work/gh.err"; then
            if grep -q 'HTTP 404' "$work/gh.err"; then
                rm -f "$file"
            else
                cat "$work/gh.err" >&2
                annotate error "Could not read $where."
                exit 1
            fi
        fi
        ;;
    --file)
        where=$2
        if [ -e "$2" ]; then
            cp "$2" "$file"
        fi
        ;;
    *)
        usage
        ;;
esac

if [ ! -e "$file" ]; then
    annotate warning "There is no $where; using the defaults: $DEFAULTS."
    jq -c -n "$DEFAULTS"
    exit 0
fi

if ! json=$(yq -o=json -I=0 '.' "$file" 2>"$work/yq.err"); then
    annotate error "$where is not valid YAML: $(head -n1 "$work/yq.err")"
    exit 1
fi

# An empty file is a document without settings.
if ! jq -c -n --argjson cfg "${json:-null}" --argjson defaults "$DEFAULTS" \
        --argjson flavors "$FLAVORS" '
    def unknown($obj; $known; $where):
        ($obj | keys - $known) as $u
        | if $u == [] then . else error("unknown setting(s) \($u | join(", ")) in \($where)") end;
    ($cfg // {})
    | if type == "object" then . else error("the file must be a mapping of settings") end
    | unknown(.; ["evetest"]; "the file")
    | if has("evetest") then
        .evetest |= (
          if type == "object" then . else error("evetest must be a mapping") end
          | unknown(.; ["hypervisors"]; "evetest")
          | if has("hypervisors") then
              .hypervisors |= (
                if type == "array" and length > 0 then . else
                  error("evetest.hypervisors must be a non-empty list") end
                | map(if type == "string" and IN($flavors[]) then . else
                    error("unknown EVE flavor \(tojson) in evetest.hypervisors; known: \($flavors | join(", "))") end)
                | reduce .[] as $hv ([]; if IN(.[]; $hv) then . else . + [$hv] end))
            else . end)
      else . end
    | $defaults * .
' 2>"$work/jq.err"; then
    annotate error "$where: $(sed -e 's/^jq: error (at <unknown>): //' "$work/jq.err" | head -n1)"
    exit 1
fi
