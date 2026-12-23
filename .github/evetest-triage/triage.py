#!/usr/bin/env python3
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic halves of the weekly evetest triage (evetest-triage.yml).

  triage.py parse  -- split NIGHTLY-LEDGER.md into one JSON record per failing
                      test occurrence, with a stable id and an Allure deep link.
  triage.py render -- take Claude's grouping of those records into issues,
                      compute counts/dates/links from the records themselves,
                      apply the recurrence filter and produce the Slack message
                      plus a Markdown report for the job summary.
                      Each reported bug is tagged fixed, in-review, in-draft or new.

Claude only decides which records belong together, what kind of bug each group
is, and who should look at it; every number and URL in the output is derived
here from the ledger, so it cannot be invented.
"""

import argparse
import dataclasses
import datetime as dt
import http.client
import json
import os
import re
import subprocess
import sys
import urllib.request

RUN_HEADING = re.compile(
    r"^## \[(?P<date>\d{4}-\d{2}-\d{2}) -- (?P<version>\S+) \(run #(?P<run>\d+)\)\]"
    r"\((?P<url>[^)]+)\)"
)
REPORT_LINK = re.compile(r"^\[Full report\]\((?P<url>[^)]+)\)")
SUITE_HEADING = re.compile(r"^### (?P<suite>\S+): failure analysis")
TEST_HEADING = re.compile(r"^#### (?P<test>.+?)\s*$")
FAILURE_HEADING = re.compile(r"^##### Failure")
CONCLUSION_HEADING = re.compile(r"^##### Claude's conclusion")
SECTION_HEADINGS = ((FAILURE_HEADING, "failure"), (CONCLUSION_HEADING, "conclusion"))
VERSION_SHA = re.compile(r"-([0-9a-f]{7,40})$")

MAX_FAILURE_CHARS = 2500
# Slack splits a plain-text message longer than about 4000 characters, so the
# report is posted as Block Kit blocks, one section per bug, which stay in one
# message within these limits.
MAX_SLACK_BLOCKS = 50
MAX_SLACK_SECTION_CHARS = 3000
MAX_SLACK_HEADER_CHARS = 150
MAX_CONCLUSION_CHARS = 5000
# Claude's title and summary are capped before formatting, so a bug's section
# stays far below MAX_SLACK_SECTION_CHARS and its markup is never cut.
MAX_TITLE_CHARS = 120
MAX_SUMMARY_CHARS = 300
# Claude's answer is published, and a prompt injection could try to smuggle a
# secret out through it: token formats, Slack webhooks and long base64/hex
# runs (such as an encoded key) are replaced before it is used.
KNOWN_TOKEN = re.compile(
    r"sk-ant-[\w-]+|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w+|xox[a-z]-[\w-]+"
    r"|hooks\.slack\.com/\S+"
)
LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{64,}")
HEX_RUN = re.compile(r"[0-9a-fA-F]+")
COMMIT_SHA = re.compile(r"[0-9a-f]{7,40}")
# The emoji stands in for colour, which neither Slack nor GitHub Markdown has.
TAGS = {"fixed": "\u2705", "in-review": "\U0001f440", "in-draft": "\U0001f6a7",
        "new": "\U0001f195"}
# Categories that are reported when they recur, with their group heading and
# how one of them is counted in the intro.
REPORTED = {
    "eve": ("EVE bugs", "recurring EVE bug"),
    "test": ("Test problems", "recurring test problem"),
}


def run_from_heading(match):
    """The fields every record of a nightly run shares, from its heading."""
    sha = VERSION_SHA.search(match["version"])
    return {
        "date": match["date"],
        "run": int(match["run"]),
        "run_url": match["url"],
        "eve_version": match["version"],
        "eve_commit": sha.group(1) if sha else "",
        "report_url": "",
    }


def new_record(run, suite, index_in_run, test):
    """An empty record for one failing test of a run."""
    rec = dict(run)
    rec.update(id=f"r{run['run']}-{index_in_run}", suite=suite, test=test, allure_url="",
               failure=[], conclusion=[])
    return rec


def opens_test(lines, index):
    """Whether the '#### ' heading at lines[index] opens a test record, which
    is followed by its '##### Failure' section, unlike a '#### ' subheading
    inside a conclusion."""
    for line in lines[index + 1:]:
        if line.strip():
            return bool(FAILURE_HEADING.match(line))
    return False


def parse_ledger(text):
    """Split the ledger into one record per failing test occurrence."""
    records = []
    run = None
    suite = None
    rec = None
    section = None
    in_fence = False
    index_in_run = 0

    def flush():
        nonlocal rec
        if rec is not None:
            rec["failure"] = "\n".join(rec["failure"]).strip()[:MAX_FAILURE_CHARS]
            rec["conclusion"] = "\n".join(rec["conclusion"]).strip()[:MAX_CONCLUSION_CHARS]
            records.append(rec)
            rec = None

    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("```"):
            in_fence = not in_fence
        if not in_fence:
            match = RUN_HEADING.match(line)
            if match:
                flush()
                run = run_from_heading(match)
                suite = None
                index_in_run = 0
                continue
            match = REPORT_LINK.match(line)
            if match and run is not None:
                run["report_url"] = match["url"]
                continue
            match = SUITE_HEADING.match(line)
            if match and run is not None:
                flush()
                suite = match["suite"]
                continue
            match = TEST_HEADING.match(line)
            if match and run is not None and suite is not None and opens_test(lines, i):
                flush()
                index_in_run += 1
                rec = new_record(run, suite, index_in_run, match["test"])
                section = None
                continue
            heading = next((name for regex, name in SECTION_HEADINGS if regex.match(line)), None)
            if rec is not None and heading:
                section = heading
                continue
        if rec is not None and section is not None:
            if section == "failure" and line.startswith("```"):
                continue
            rec[section].append(line)
    flush()
    return records


def fetch_json(url, headers=None):
    """GET a JSON document, or None (with a warning) if that fails."""
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    # OSError covers URLError and timeouts, ValueError bad JSON and bad URLs.
    except (OSError, http.client.HTTPException, ValueError) as err:
        print(f"warning: cannot fetch {url}: {err}", file=sys.stderr)
        return None


def allure_leaves(node, out):
    """Collect the test cases of an Allure suites.json tree into out."""
    for child in node.get("children", []):
        if "children" in child:
            allure_leaves(child, out)
        elif "uid" in child:
            out.append(child)


def add_allure_links(records):
    """Point each record at its test case in that run's archived Allure report."""
    by_report = {}
    for rec in records:
        if rec["report_url"]:
            by_report.setdefault(rec["report_url"], []).append(rec)
    for report_url, recs in by_report.items():
        base = report_url if report_url.endswith("/") else report_url + "/"
        suites = fetch_json(base + "data/suites.json")
        if not suites:
            continue
        leaves = []
        allure_leaves(suites, leaves)
        for rec in recs:
            full = f"{rec['suite']}/{rec['test']}"
            match = [x for x in leaves if x.get("name") == full] or [
                x for x in leaves
                if x.get("name", "").startswith(rec["suite"] + "/")
                and x.get("name", "").endswith("/" + rec["test"])
            ]
            failed = [x for x in match if x.get("status") in ("failed", "broken")]
            leaf = (failed or match or [None])[0]
            if leaf and leaf.get("parentUid"):
                rec["allure_url"] = f"{base}#suites/{leaf['parentUid']}/{leaf['uid']}/"


GOMEGA_PREAMBLE = re.compile(
    r"^(Timed out after|Told to stop trying after|Failed after|The function passed to|"
    r"At one point|Yet, Eventually|Expected$|Unexpected error:)"
)


RUN_URL = re.compile(r"^https://github\.com/(?P<repo>[^/]+/[^/]+)/actions/runs/(?P<id>\d+)")


def add_job_summary_links(records):
    """Fall back to the suite job's section of the run summary, which carries
    the same Claude analysis, for records missing from the Allure report."""
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    jobs_by_run = {}
    for rec in records:
        if rec["allure_url"]:
            continue
        match = RUN_URL.match(rec["run_url"])
        if not match:
            continue
        run_id = match["id"]
        if run_id not in jobs_by_run:
            jobs = {}
            api = f"https://api.github.com/repos/{match['repo']}/actions/runs/{run_id}/jobs"
            for page in range(1, 6):
                data = fetch_json(f"{api}?per_page=100&page={page}", headers)
                if not data or not data.get("jobs"):
                    break
                jobs.update({j["name"]: j["id"] for j in data["jobs"]})
            jobs_by_run[run_id] = jobs
        job_id = jobs_by_run[run_id].get(f"Run suite {rec['suite']}")
        if job_id:
            rec["summary_url"] = f"{rec['run_url']}#summary-{job_id}"


def failure_url(rec):
    """The most specific link to a record's failure that is available."""
    return rec["allure_url"] or rec.get("summary_url") or rec["report_url"] or rec["run_url"]


def first_line(text, limit=160):
    """The first line of a failure message that is not Gomega boilerplate."""
    for line in text.splitlines():
        line = line.strip()
        if line and not GOMEGA_PREAMBLE.match(line):
            return line[:limit]
    return ""


def root_cause_snippet(conclusion, limit=220):
    """The root cause line of Claude's per-run conclusion, without markup."""
    match = re.search(r"Root cause\W*(.+)", conclusion)
    text = match.group(1) if match else first_line(conclusion, limit * 2)
    return re.sub(r"[*`]", "", text).strip()[:limit]


def tsv_field(text):
    """Text that stays in its index.tsv column."""
    return re.sub(r"\s", " ", text)


def cmd_parse(args):
    """The parse subcommand."""
    with open(args.ledger, encoding="utf-8") as src:
        records = parse_ledger(src.read())
    if not args.no_allure:
        today = dt.date.fromisoformat(args.today)
        cutoff = (today - dt.timedelta(days=args.history_days)).isoformat()
        recent = [r for r in records if r["date"] >= cutoff]
        add_allure_links(recent)
        add_job_summary_links(recent)
    with open(args.records, "w", encoding="utf-8") as out:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    with open(args.index, "w", encoding="utf-8") as out:
        for rec in records:
            fields = (rec["id"], rec["date"], f"{rec['suite']}/{rec['test']}",
                      first_line(rec["failure"]), root_cause_snippet(rec["conclusion"]))
            out.write("\t".join(tsv_field(f) for f in fields) + "\n")
    print(f"parsed {len(records)} failure records from {args.ledger}")


def slack_escape(text):
    """Escape the characters Slack mrkdwn treats as markup."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_link(url, label):
    """A Slack mrkdwn link, or the bare label without a URL."""
    return f"<{url}|{slack_escape(label)}>" if url else slack_escape(label)


def slack_payload(title, intro, groups, footer, details_link):
    """One Slack message: a header block with the title, a section for the
    intro, for each group's heading (if any) and for each of its bugs, and the footer
    as a context block. Bugs beyond the block limit are replaced by a pointer
    to the triage details."""
    def section(text):
        if len(text) > MAX_SLACK_SECTION_CHARS:
            text = text[: MAX_SLACK_SECTION_CHARS - 1] + "…"
        return {"type": "section", "text": {"type": "mrkdwn", "text": text}}

    entries = []
    for heading, items in groups:
        entries += [(True, heading)] if heading else []
        entries += [(False, item) for item in items]
    room = MAX_SLACK_BLOCKS - 2 - (1 if footer else 0)
    if len(entries) > room:
        kept = entries[: room - 1]
        while kept and kept[-1][0]:
            kept.pop()
        dropped = sum(1 for is_heading, _ in entries[len(kept):] if not is_heading)
        entries = kept + [(False, f"…and {dropped} more, see {details_link}.")]
    header = {"type": "plain_text", "text": title[:MAX_SLACK_HEADER_CHARS]}
    blocks = [{"type": "header", "text": header}]
    blocks += [section(intro)] + [section(text) for _, text in entries]
    if footer:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": footer}]})
    # The text is the notification and fallback; the blocks are what is shown.
    return {"text": f"{title}: {intro}", "blocks": blocks,
            "unfurl_links": False, "unfurl_media": False}


def load_team(path):
    """Team members by lowercase GitHub login."""
    with open(path, encoding="utf-8") as src:
        team = json.load(src)
    return {member["github"].lower(): member for member in team.get("members", [])}


class SlackFormat:
    """Slack mrkdwn, for the webhook. Tags people by Slack member ID."""

    escape = staticmethod(slack_escape)
    link = staticmethod(slack_link)
    # Non-breaking spaces: plain leading spaces may be dropped when rendered.
    item, indent = "• ", "\n" + "\u00a0" * 4

    @staticmethod
    def bold(text):
        """Bold text."""
        return f"*{text}*"

    @staticmethod
    def italic(text):
        """Italic text."""
        return f"_{text}_"

    @staticmethod
    def mention(member):
        """A tag that notifies the team member, or their login without a Slack ID."""
        return f"<@{member['slack']}>" if member.get("slack") else f"@{member['github']}"


class MarkdownFormat:
    """GitHub Markdown, for the job summary. Tags people by GitHub login."""

    item, indent = "- ", "<br>\n  "

    @staticmethod
    def escape(text):
        """Text as is; Claude's titles and summaries are plain prose."""
        return text

    @staticmethod
    def link(url, label):
        """A Markdown link, or the bare label without a URL."""
        return f"[{label}]({url})" if url else label

    @staticmethod
    def bold(text):
        """Bold text."""
        return f"**{text}**"

    @staticmethod
    def italic(text):
        """Italic text."""
        return f"_{text}_"

    @staticmethod
    def mention(member):
        """The team member's GitHub login."""
        return f"@{member['github']}"


def redact_long_run(match):
    """[redacted] for a long run that is hex or mixes cases and digits like
    base64; a long identifier path such as a kernel stack stays readable."""
    text = match.group(0)
    mixed = (any(c.isupper() for c in text) and any(c.islower() for c in text)
             and any(c.isdigit() for c in text))
    return "[redacted]" if mixed or HEX_RUN.fullmatch(text) else text


def redact_answer(value):
    """The value (Claude's answer or a part of it) with every string that
    looks like a secret replaced by [redacted]."""
    if isinstance(value, str):
        return LONG_RUN.sub(redact_long_run, KNOWN_TOKEN.sub("[redacted]", value))
    if isinstance(value, list):
        return [redact_answer(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_answer(item) for key, item in value.items()}
    return value


def shorten(text, limit):
    """The text cut to at most limit characters."""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def table_cell(value):
    """A value made safe for one cell of a Markdown table."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def load_records(path):
    """The parsed ledger records by id."""
    records = {}
    with open(path, encoding="utf-8") as src:
        for line in src:
            rec = json.loads(line)
            records[rec["id"]] = rec
    return records


def attach_records(triage, records):
    """Claude's issues with their records attached, each record to the first
    issue citing it, and the set of record ids that were assigned."""
    assigned = set()
    issues = []
    for number, raw in enumerate(triage.get("issues", []), start=1):
        recs = []
        for rid in raw.get("records", []):
            if rid in records and rid not in assigned:
                recs.append(records[rid])
                assigned.add(rid)
        unknown = sum(1 for rid in raw.get("records", []) if rid not in records)
        if unknown:
            # Nothing of Claude's answer is logged: it is untrusted text.
            print(f"warning: issue {number} cites {unknown} unknown record id(s)", file=sys.stderr)
        if recs:
            recs.sort(key=lambda r: (r["date"], r["run"]))
            issues.append(dict(raw, recs=recs, first=recs[0], latest=recs[-1]))
    return issues, assigned


def load_by_number(path):
    """A list of PRs or issues written by gh, by number; None without a path."""
    if not path:
        return None
    with open(path, encoding="utf-8") as src:
        return {item["number"]: item for item in json.load(src)}


def reported_records(path):
    """The ids of the records behind the bugs an earlier job summary reported,
    from the last column of its table; None without a summary."""
    if not path or not os.path.exists(path):
        return None
    ids = set()
    with open(path, encoding="utf-8") as src:
        for line in src:
            if line.startswith("| reported |"):
                ids.update(line.rstrip().rstrip("|").rsplit("|", 1)[1].split())
    return ids


def contains_commit(src, commit, ancestor):
    """Whether commit is ancestor or descends from it in the checkout src;
    None if that cannot be told."""
    if not (src and commit and ancestor):
        return None
    status = subprocess.run(["git", "-C", src, "merge-base", "--is-ancestor", ancestor, commit],
                            check=False, capture_output=True).returncode
    return {0: True, 1: False}.get(status)


def apply_verdicts(issues, args, window_start, history_start):
    """Count each issue's runs and decide whether it is reported."""
    for issue in issues:
        week = [r for r in issue["recs"] if r["date"] > window_start]
        issue["week_runs"] = len({r["run"] for r in week})
        issue["history_runs"] = len({r["run"] for r in issue["recs"] if r["date"] > history_start})
        if not week:
            issue["verdict"] = "not seen in window"
        elif issue.get("category") not in REPORTED:
            issue["verdict"] = f"filtered: {issue.get('category')}"
        elif issue["history_runs"] < args.min_occurrences:
            issue["verdict"] = (f"filtered: seen in {issue['history_runs']} run(s) "
                                f"in {args.history_days}d")
        else:
            issue["verdict"] = "reported"


@dataclasses.dataclass
class Context:  # pylint: disable=too-many-instance-attributes
    """What rendering needs besides the issues themselves."""

    args: argparse.Namespace
    team: dict
    window_start: str
    ledger_start_run: int
    # PRs by number; without open_prs every PR Claude lists counts as open.
    open_prs: dict = None
    merged_prs: dict = None
    closed_issues: dict = None
    # Record ids behind the previously reported bugs, None if unknown.
    previous: set = None

    @property
    def repo_url(self):
        """The repository's GitHub URL."""
        return f"https://github.com/{self.args.repo}"


@dataclasses.dataclass
class FixState:
    """The numbers of the PRs Claude listed for an issue, by what became of them."""

    open: list
    draft: list
    merged: list
    # Merged, but not a high confidence fix.
    possible: list
    # Merged, yet a run that included the merge still failed.
    ineffective: list
    # Merged, but whether the failing runs included the merge is unknown.
    unchecked: list
    tag: str


def merged_list(state, issue, merged, ctx):
    """The list of state for a merged PR, by whether a failing run included it."""
    commit = (merged.get("mergeCommit") or {}).get("oid", "")
    included = [contains_commit(ctx.args.src, r["eve_commit"], commit) for r in issue["recs"]]
    if True in included:
        return state.ineffective
    return state.unchecked if None in included else state.merged


def fix_state(issue, ctx):
    """Sort an issue's fix PRs and decide its tag. Only a high confidence PR
    makes a bug fixed, in-review or in-draft."""
    state = FixState([], [], [], [], [], [], "")
    high = set()
    for fix in issue.get("fix_prs", []):
        number = fix.get("number")
        if not isinstance(number, int) or number <= 0:
            continue
        if fix.get("confidence") == "high":
            high.add(number)
        merged = (ctx.merged_prs or {}).get(number)
        if merged:
            merged_list(state, issue, merged, ctx).append(number)
        elif ctx.open_prs is None:
            state.open.append(number)
        elif number in ctx.open_prs:
            draft = ctx.open_prs[number].get("isDraft")
            (state.draft if draft else state.open).append(number)
    state.possible = [n for n in state.merged if n not in high]
    state.merged = [n for n in state.merged if n in high]
    if state.merged:
        state.tag = "fixed"
    elif high.intersection(state.open):
        state.tag = "in-review"
    elif high.intersection(state.draft):
        state.tag = "in-draft"
    elif ctx.previous is not None and not ctx.previous.intersection(r["id"] for r in issue["recs"]):
        state.tag = "new"
    return state


def cached_fix_state(issue, ctx):
    """fix_state, computed once per issue as it runs git."""
    if "fix_state" not in issue:
        issue["fix_state"] = fix_state(issue, ctx)
    return issue["fix_state"]


def pr_links(fmt, ctx, numbers):
    """Links to the first two of the PRs."""
    return ", ".join(fmt.link(f"{ctx.repo_url}/pull/{n}", f"#{n}") for n in numbers[:2])


def tagged_title(issue, ctx):
    """The issue's title, prefixed with its tag if it has one."""
    tag = cached_fix_state(issue, ctx).tag
    title = shorten(issue["title"], MAX_TITLE_CHARS)
    return f"{TAGS[tag]} [{tag}] {title}" if tag else title


def tracked_in(fmt, issue, ctx):
    """The sentence linking the first two issues that report the bug, if any."""
    tracked = [t["number"] for t in issue.get("tracking_issues", [])
               if isinstance(t.get("number"), int) and t["number"] > 0]
    if not tracked:
        return ""
    return ". Tracked in " + ", ".join(
        fmt.link(f"{ctx.repo_url}/issues/{n}", f"#{n}")
        + (" (closed)" if n in (ctx.closed_issues or {}) else "")
        for n in tracked[:2])


def bug_line(fmt, issue, ctx):
    """One reported bug: its title and summary, then its counts and links."""
    latest, first = issue["latest"], issue["first"]
    repo_url = ctx.repo_url
    if first["run"] == ctx.ledger_start_run:
        first_desc = f"seen since {first['date']} (oldest ledger entry)"
    else:
        first_desc = f"first seen {first['date']}"
    sha = first["eve_commit"]
    if sha:
        first_desc += " on " + fmt.link(f"{repo_url}/tree/{sha}", sha[:8])
    intro_sha = str((issue.get("introduced_by") or {}).get("commit", ""))
    # Claude's value goes into a URL, so it must be a plain commit SHA.
    if COMMIT_SHA.fullmatch(intro_sha):
        first_desc += ", likely introduced by " + fmt.link(f"{repo_url}/commit/{intro_sha}",
                                                           intro_sha[:9])
    stats = (
        f"{issue['history_runs']} runs in {ctx.args.history_days}d "
        f"({issue['week_runs']} this week), {first_desc}. "
        f"Latest failure: {fmt.link(failure_url(latest), latest['date'])}"
    )
    stats += tracked_in(fmt, issue, ctx)
    state = cached_fix_state(issue, ctx)
    for label, numbers in (("Fixed by", state.merged),
                           ("Possible fix merged:", state.possible), ("Fix in review:", state.open),
                           ("Draft fix:", state.draft),
                           ("Still failing with", state.ineffective),
                           ("Merged, unverified:", state.unchecked)):
        if numbers:
            stats += f". {label} " + pr_links(fmt, ctx, numbers)
    members = [ctx.team.get(o["github"].lower()) for o in issue.get("owners", [])[:2]]
    owners = [fmt.mention(member) for member in members if member]
    stats += ". " + (" ".join(owners) if owners else "Owner: ?")
    return (f"{fmt.item}{fmt.bold(fmt.escape(tagged_title(issue, ctx)))}: "
            f"{fmt.escape(shorten(issue.get('summary', ''), MAX_SUMMARY_CHARS))}"
            f"{fmt.indent}{stats}")


def plural(count, noun):
    """'1 noun' or 'N nouns'."""
    return f"{count} {noun}{'' if count == 1 else 's'}"


def message_parts(fmt, ctx, issues, unassigned):
    """The intro line, the reported issues as (heading, lines) groups, one per
    reported category that has any, and the footer (or None). A lone group
    has no heading."""
    args = ctx.args
    if args.incomplete:
        intro = (f"{ctx.window_start} to {args.today}: the triage did not finish "
                 f"({args.incomplete}), see the {fmt.link(args.run_url, 'triage details')}.")
        return intro, [], None
    reported = [i for i in issues if i["verdict"] == "reported"]
    reported.sort(key=lambda i: (-i["history_runs"], i["first"]["date"]))
    groups, counts = [], []
    for category, (heading, noun) in REPORTED.items():
        lines = [bug_line(fmt, i, ctx) for i in reported if i["category"] == category]
        if lines or category == "eve":
            counts.append(plural(len(lines), noun))
        if lines:
            groups.append((fmt.bold(heading), lines))
    intro = (
        f"{ctx.window_start} to {args.today}: {' and '.join(counts)} "
        f"({fmt.link(args.pages_url, 'Allure')} · {fmt.link(args.ledger_url, 'ledger')} · "
        f"{fmt.link(args.run_url, 'triage details')})"
    )
    if not reported:
        intro += ". Nothing recurring this week."
    filtered = [i["category"] for i in issues if i["verdict"].startswith("filtered")]
    footer = None
    if filtered or unassigned:
        footer = (
            f"Filtered out: {filtered.count('infra')} infra, "
            f"{filtered.count('harness')} harness, "
            f"{sum(filtered.count(c) for c in REPORTED)} one-off, "
            f"{filtered.count('unknown')} unclear"
            + (f", {len(unassigned)} unclassified record(s)" if unassigned else "")
            + "."
        )
        footer = fmt.italic(footer)
    if len(groups) == 1:
        groups = [(None, groups[0][1])]
    return intro, groups, footer


def markdown_message(title, intro, groups, footer):
    """The Slack message in GitHub Markdown, for the job summary."""
    message = [MarkdownFormat.bold(title), "", intro]
    for heading, lines in groups:
        message += (["", heading] if heading else []) + [""] + lines
    if footer:
        message += ["", footer]
    return message


def markdown_report(ctx, issues, unassigned, message):
    """The job summary: every issue in the window with its verdict, then the
    message as posted to Slack."""
    args = ctx.args
    lines = [
        f"## Evetest triage: {args.branch}, {ctx.window_start} to {args.today}",
        "",
        f"Recurrence threshold: at least {args.min_occurrences} nightly runs "
        f"in the last {args.history_days} days.",
        "",
        "| Verdict | Category | Issue | Runs (week / history) | First seen | Owners "
        "| GitHub issues | Fix PRs | Records |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    order = sorted(issues, key=lambda i: (i["verdict"] != "reported", i["verdict"],
                                          -i["history_runs"]))
    for issue in order:
        if issue["verdict"] == "not seen in window":
            continue
        first = issue["first"]
        owners = ", ".join(f"{o['github']} ({o.get('reason', '')})"
                           for o in issue.get("owners", []))
        prs = ", ".join(f"#{p['number']} ({p.get('confidence', '')})"
                        for p in issue.get("fix_prs", []))
        tracked = ", ".join(f"#{t['number']}" for t in issue.get("tracking_issues", []))
        # Only posted bugs are tagged.
        reported = issue["verdict"] == "reported"
        title = tagged_title(issue, ctx) if reported else issue["title"]
        lines.append(
            f"| {issue['verdict']} | {issue.get('category')} "
            f"| [{table_cell(title)}]({failure_url(issue['latest'])})"
            f"<br>{table_cell(issue.get('summary', ''))}"
            f"<br>_{table_cell(issue.get('category_reason', ''))}_ "
            f"| {issue['week_runs']} / {issue['history_runs']} "
            f"| {first['date']} ({first['eve_commit'][:8]}) | {table_cell(owners)} "
            f"| {table_cell(tracked)} "
            f"| {table_cell(prs)} | {' '.join(r['id'] for r in issue['recs'])} |"
        )
    if unassigned:
        lines += ["", "Records in the window that Claude did not assign to any issue: "
                  + ", ".join(unassigned)]
    lines += ["", "### Message posted to Slack", ""] + message + [""]
    return "\n".join(lines)


def cmd_render(args):
    """The render subcommand."""
    records = load_records(args.records)
    with open(args.triage, encoding="utf-8") as src:
        triage = redact_answer(json.load(src))
    if args.triage_out:
        with open(args.triage_out, "w", encoding="utf-8") as out:
            json.dump(triage, out, indent=1)
    today = dt.date.fromisoformat(args.today)
    window_start = (today - dt.timedelta(days=args.lookback_days)).isoformat()
    history_start = (today - dt.timedelta(days=args.history_days)).isoformat()

    issues, assigned = attach_records(triage, records)
    apply_verdicts(issues, args, window_start, history_start)
    unassigned = sorted({rid for rid, r in records.items() if r["date"] > window_start}
                        - assigned) if not args.incomplete else []
    ctx = Context(args=args, team=load_team(args.team), window_start=window_start,
                  ledger_start_run=min((r["run"] for r in records.values()), default=None),
                  open_prs=load_by_number(args.open_prs),
                  merged_prs=load_by_number(args.merged_prs),
                  closed_issues=load_by_number(args.closed_issues),
                  previous=reported_records(args.previous_summary))
    title = f"Evetest weekly triage: {args.branch}"
    if args.incomplete:
        args.incomplete = re.sub(r"[^\w .-]", "", args.incomplete)[:80]
        title += " (incomplete)"

    with open(args.slack_out, "w", encoding="utf-8") as out:
        json.dump(slack_payload(title, *message_parts(SlackFormat, ctx, issues, unassigned),
                                slack_link(args.run_url, "triage details")), out)
    message = markdown_message(title, *message_parts(MarkdownFormat, ctx, issues, unassigned))
    with open(args.markdown_out, "w", encoding="utf-8") as out:
        out.write(markdown_report(ctx, issues, unassigned, message))


def main():
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    cmd = sub.add_parser("parse")
    cmd.add_argument("--ledger", required=True)
    cmd.add_argument("--records", required=True, help="output: one JSON record per line")
    cmd.add_argument("--index", required=True,
                     help="output: one tab-separated summary line per record")
    cmd.add_argument("--today", default=dt.date.today().isoformat())
    cmd.add_argument("--history-days", type=int, default=30,
                     help="only look up Allure links this far back")
    cmd.add_argument("--no-allure", action="store_true")
    cmd.set_defaults(func=cmd_parse)

    cmd = sub.add_parser("render")
    cmd.add_argument("--records", required=True)
    cmd.add_argument("--triage", required=True, help="Claude's structured output")
    cmd.add_argument("--triage-out", default="",
                     help="output: Claude's structured output with secret-like strings redacted")
    cmd.add_argument("--team", required=True)
    cmd.add_argument("--open-prs", default="", help="open-prs.json")
    cmd.add_argument("--merged-prs", default="", help="merged-prs.json")
    cmd.add_argument("--closed-issues", default="", help="closed-issues.json")
    cmd.add_argument("--previous-summary", default="",
                     help="job summary of the previously posted report, to tag new bugs")
    cmd.add_argument("--src", default="",
                     help="checkout, to tell whether a failing run already had a merged fix")
    cmd.add_argument("--repo", required=True, help="owner/name")
    cmd.add_argument("--branch", required=True)
    cmd.add_argument("--today", default=dt.date.today().isoformat())
    cmd.add_argument("--lookback-days", type=int, default=7)
    cmd.add_argument("--history-days", type=int, default=30)
    cmd.add_argument("--min-occurrences", type=int, default=2)
    cmd.add_argument("--pages-url", default="")
    cmd.add_argument("--ledger-url", default="")
    cmd.add_argument("--run-url", default="")
    cmd.add_argument("--incomplete", default="",
                     help="why Claude did not finish; reported instead of the issues")
    cmd.add_argument("--slack-out", required=True, help="Slack webhook payload (JSON)")
    cmd.add_argument("--markdown-out", required=True)
    cmd.set_defaults(func=cmd_render)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
