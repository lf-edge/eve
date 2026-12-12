#!/usr/bin/env python3
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Helpers for the weekly coverage triage of evetest-triage.yml.

  parse   aggregate a Go text coverage profile (go tool covdata textfmt) of
          the nightly evetest run by function, file and package, for Claude
  render  turn Claude's least covered areas into a Slack message and a job
          summary, with the statement counts computed from the profile
"""

import argparse
import bisect
import collections
import json
import os
import re
import sys

import triage

MODULE_PREFIX = "github.com/lf-edge/eve/"
KUBE_INIT = "pkg/kube/kube-init/"
PROFILE_LINE = re.compile(
    r"^(?P<path>.+):(?P<start>\d+)\.\d+,(?P<end>\d+)\.\d+ (?P<stmts>\d+) (?P<count>\d+)$")
FUNC_DECL = re.compile(
    r"^func\s+(?:\(\s*(?:\w+\s+)?\*?\s*(?P<recv>\w+)(?:\[[^\]]*\])?\s*\)\s*)?(?P<name>\w+)")
GENERATED = re.compile(r"^// Code generated .* DO NOT EDIT\.$", re.MULTILINE)
PACKAGE_LEVEL = "(package level)"
MAX_RANGES = 12
MAX_TEXT_CHARS = 300
MAX_IDEA_CHARS = 400


def repo_path(path):
    """A profile file name as a path relative to the repository root."""
    if path.startswith(MODULE_PREFIX):
        return path[len(MODULE_PREFIX):]
    if "/" + KUBE_INIT in path:
        return KUBE_INIT + path.split("/" + KUBE_INIT, 1)[1]
    return path


def module_of(path):
    """The name under which a file's coverage is totalled."""
    if path.startswith(KUBE_INIT):
        return "kube-init"
    if path.startswith("pkg/pillar/"):
        return "pillar"
    return "/".join(path.split("/")[:2])


def parse_profile(text):
    """The blocks of a text profile by repository path, each as (start line,
    end line, statements, count), with duplicates merged."""
    blocks = {}
    for line in text.splitlines():
        match = PROFILE_LINE.match(line)
        if not match:
            continue
        path = repo_path(match["path"])
        key = (path, int(match["start"]), int(match["end"]), line.split(" ", 1)[0])
        count = int(match["count"])
        if key not in blocks or count > blocks[key][1]:
            blocks[key] = (int(match["stmts"]), count)
    by_path = collections.defaultdict(list)
    for (path, start, end, _), (stmts, count) in blocks.items():
        by_path[path].append((start, end, stmts, count))
    for path_blocks in by_path.values():
        path_blocks.sort()
    return by_path


def func_starts(source):
    """The top-level functions of a Go source file as sorted (line, name)
    pairs, methods named Type.Method."""
    starts = []
    for number, line in enumerate(source.splitlines(), start=1):
        match = FUNC_DECL.match(line)
        if match:
            name = f"{match['recv']}.{match['name']}" if match["recv"] else match["name"]
            starts.append((number, name))
    return starts


def line_ranges(spans):
    """Sorted, merged 'a-b' line ranges of (start, end) spans."""
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    text = [f"{a}-{b}" if a != b else str(a) for a, b in merged[:MAX_RANGES]]
    return ",".join(text) + (",…" if len(merged) > MAX_RANGES else "")


def new_total():
    """Statement counters."""
    return {"stmts": 0, "covered": 0}


def pct(total):
    """The covered share of statements, in percent."""
    return 100.0 * total["covered"] / total["stmts"] if total["stmts"] else 100.0


def file_functions(path, blocks, source):
    """The per-function rows of one file's blocks."""
    starts = func_starts(source) if source else []
    lines = [line for line, _ in starts]
    per_func = {}
    for start, end, stmts, count in blocks:
        index = bisect.bisect_right(lines, start) - 1
        line, name = starts[index] if index >= 0 else (0, PACKAGE_LEVEL if source else "?")
        row = per_func.setdefault(name, {"path": path, "function": name, "line": line,
                                         "stmts": 0, "covered": 0, "spans": []})
        row["stmts"] += stmts
        if count:
            row["covered"] += stmts
        else:
            row["spans"].append((start, end))
    for row in per_func.values():
        row["uncovered"] = row["stmts"] - row["covered"]
        row["uncovered_lines"] = line_ranges(row.pop("spans"))
    return list(per_func.values())


def aggregate(by_path, read_source):
    """Per-function rows and totals of the profile. read_source(path) returns
    the file's Go source, or None when it is not available."""
    functions, modules, generated = [], collections.defaultdict(new_total), 0
    for path, blocks in by_path.items():
        source = read_source(path)
        if source is not None and GENERATED.search(source):
            generated += 1
            continue
        for row in file_functions(path, blocks, source):
            modules[module_of(path)]["stmts"] += row["stmts"]
            modules[module_of(path)]["covered"] += row["covered"]
            functions.append(row)
    functions.sort(key=lambda r: (-r["uncovered"], r["path"], r["line"]))
    return functions, dict(modules), generated


def rollup(functions, key):
    """Totals of the function rows grouped by key(row), most uncovered first."""
    totals = collections.defaultdict(new_total)
    for row in functions:
        totals[key(row)]["stmts"] += row["stmts"]
        totals[key(row)]["covered"] += row["covered"]
    return sorted(totals.items(), key=lambda kv: (kv[1]["covered"] - kv[1]["stmts"], kv[0]))


def write_tsv(path, header, rows):
    """A tab-separated file with a header line."""
    with open(path, "w", encoding="utf-8") as out:
        out.write("\t".join(header) + "\n")
        for row in rows:
            out.write("\t".join(triage.tsv_field(str(field)) for field in row) + "\n")


def cmd_parse(args):
    """The parse subcommand."""
    with open(args.profile, encoding="utf-8") as src:
        by_path = parse_profile(src.read())

    def read_source(path):
        try:
            with open(os.path.join(args.src, path), encoding="utf-8") as src:
                return src.read()
        except OSError:
            return None

    functions, modules, generated = aggregate(by_path, read_source)
    write_tsv(os.path.join(args.out, "functions.tsv"),
              ("path", "function", "line", "statements", "uncovered", "covered%",
               "uncovered_lines"),
              ((r["path"], r["function"], r["line"], r["stmts"], r["uncovered"],
                f"{pct(r):.0f}", r["uncovered_lines"]) for r in functions))
    for name, key in (("files", lambda r: r["path"]),
                      ("packages", lambda r: os.path.dirname(r["path"]))):
        write_tsv(os.path.join(args.out, f"{name}.tsv"),
                  (name[:-1], "statements", "uncovered", "covered%"),
                  ((k, t["stmts"], t["stmts"] - t["covered"], f"{pct(t):.0f}")
                   for k, t in rollup(functions, key)))
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as out:
        json.dump({"modules": modules, "generated_files": generated}, out, indent=1)
    print(f"{len(functions)} functions in {len(by_path) - generated} files "
          f"({generated} generated files skipped)")


def load_functions(path):
    """The functions.tsv rows by path and function name."""
    functions = collections.defaultdict(dict)
    with open(path, encoding="utf-8") as src:
        next(src)
        for line in src:
            fields = line.rstrip("\n").split("\t")
            functions[fields[0]][fields[1]] = {
                "path": fields[0], "function": fields[1], "line": int(fields[2]),
                "stmts": int(fields[3]), "uncovered": int(fields[4])}
    return functions


def resolve_area(area, functions):
    """The function rows of the code an area names, unknown names left out,
    and how many names were unknown."""
    picked, unknown = {}, 0
    for entry in area.get("code", []):
        path = str(entry.get("path", ""))
        if path not in functions:
            unknown += 1
            continue
        names = entry.get("functions") or list(functions[path])
        for name in names:
            row = functions[path].get(str(name))
            if row:
                picked[(path, row["function"])] = row
            else:
                unknown += 1
    return list(picked.values()), unknown


def area_counts(raw, rows):
    """An area with the counts of its function rows: its files, most
    uncovered first with the line of their most uncovered function, and the
    module holding most of its uncovered code."""
    files = collections.defaultdict(lambda: {"uncovered": 0, "line": 0, "top": -1})
    by_module = collections.Counter()
    for row in rows:
        entry = files[row["path"]]
        entry["uncovered"] += row["uncovered"]
        if row["uncovered"] > entry["top"]:
            entry["top"], entry["line"] = row["uncovered"], row["line"]
        by_module[module_of(row["path"])] += row["uncovered"]
    return dict(raw, rows=rows, stmts=sum(r["stmts"] for r in rows),
                uncovered=sum(r["uncovered"] for r in rows),
                files=sorted(files.items(), key=lambda kv: (-kv[1]["uncovered"], kv[0])),
                module=by_module.most_common(1)[0][0])


def resolve_areas(answer, functions, limit, kube_init=0):
    """Claude's areas with their counts, most uncovered first, at most limit,
    of which up to kube_init are reserved for kube-init areas."""
    areas = []
    for number, raw in enumerate(answer.get("areas", []), start=1):
        rows, unknown = resolve_area(raw, functions)
        if unknown:
            # Nothing of Claude's answer is logged: it is untrusted text.
            print(f"warning: area {number} names {unknown} unknown file(s) or function(s)",
                  file=sys.stderr)
        # An area of only empty functions has no statements to report.
        if rows and sum(r["stmts"] for r in rows):
            areas.append(area_counts(raw, rows))
    areas.sort(key=lambda a: -a["uncovered"])
    reserved = [a for a in areas if a["module"] == "kube-init"][:min(kube_init, limit)]
    rest = [a for a in areas if a not in reserved][:limit - len(reserved)]
    return sorted(reserved + rest, key=lambda a: -a["uncovered"])


def area_line(fmt, area, args):
    """One reported area: its title and feature, then its counts and links."""
    covered = 100.0 * (area["stmts"] - area["uncovered"]) / area["stmts"]
    blob = f"https://github.com/{args.repo}/blob/{args.commit}"
    links = [fmt.link(f"{blob}/{path}#L{info['line']}" if info["line"] else f"{blob}/{path}",
                      os.path.basename(path))
             for path, info in area["files"][:2]]
    more = len(area["files"]) - 2
    where = ", ".join(links) + (f" and {triage.plural(more, 'more file')}" if more > 0 else "")
    stats = (f"{area['uncovered']} of {area['stmts']} statements uncovered "
             f"({covered:.0f}% covered), mostly in {where}.")
    idea = area.get("test_idea", "")
    if idea:
        stats += f" Test idea: {fmt.escape(triage.shorten(idea, MAX_IDEA_CHARS))}"
    stats += " " + owners_text(fmt, area, args.team)
    return (f"{fmt.item}{fmt.bold(fmt.escape(triage.shorten(area.get('title', ''), 120)))}: "
            f"{fmt.escape(triage.shorten(area.get('feature', ''), MAX_TEXT_CHARS))}"
            f"{fmt.indent}{stats}")


def owners_text(fmt, area, team):
    """Tags for up to two of the area's owners who are on the team."""
    members = [team.get(str(o.get("github", "")).lower()) for o in area.get("owners", [])[:2]]
    owners = [fmt.mention(member) for member in members if member]
    return " ".join(owners) if owners else "Owner: ?"


def totals_text(modules):
    """'pillar 63.5% and kube-init 57.8%'."""
    parts = [f"{name} {pct(total):.1f}%" for name, total in sorted(modules.items())]
    return " and ".join(parts)


def message_parts(fmt, args, areas, answer, modules):
    """The intro line, the areas grouped by module (headed only when there are
    several modules), and the footer."""
    links = (f"{fmt.link(args.coverage_url, 'coverage report')} · "
             f"{fmt.link(args.details_url, 'triage details')}")
    run = fmt.link(args.run_url, f"nightly run #{args.run_number}")
    commit = fmt.link(f"https://github.com/{args.repo}/tree/{args.commit}", args.commit[:8])
    if args.incomplete:
        intro = (f"Coverage of {run} ({args.run_date}): the triage did not finish "
                 f"({args.incomplete}), see the {fmt.link(args.details_url, 'triage details')}.")
        return intro, [], None
    intro = (f"Coverage of {run} ({args.run_date}, {commit}): {totals_text(modules)} of "
             f"statements covered ({links}). ")
    if args.missing_suites:
        intro += (f"The coverage of {fmt.escape(', '.join(args.missing_suites))} is missing, "
                  f"so code only they run looks untested. ")
    intro += (f"The {triage.plural(len(areas), 'least covered area')}:" if areas
              else "No uncovered area was identified.")
    skipped = [triage.shorten(str(s.get("title", "")), 80) for s in answer.get("skipped", [])]
    footer = None
    if skipped:
        footer = fmt.italic(fmt.escape("Left out as out of evetest's reach: "
                                       + "; ".join(skipped[:5])
                                       + (f" and {len(skipped) - 5} more" if len(skipped) > 5
                                          else "") + "."))
    groups = []
    for module in sorted({a["module"] for a in areas}, key=lambda m: (m != "pillar", m)):
        lines = [area_line(fmt, a, args) for a in areas if a["module"] == module]
        groups.append((fmt.bold(module), lines))
    if len(groups) == 1:
        groups = [(None, groups[0][1])]
    return intro, groups, footer


def markdown_report(args, areas, answer, modules, message):
    """The job summary: the totals, every reported area with its code, the
    areas left out with the reason, then the message as posted to Slack."""
    lines = [f"## Evetest coverage triage: {args.branch}, nightly run #{args.run_number} "
             f"({args.run_date})", "", "| Module | Statements | Covered |", "|---|---|---|"]
    lines += [f"| {name} | {total['stmts']} | {pct(total):.1f}% |"
              for name, total in sorted(modules.items())]
    lines += ["", "| Area | Module | Uncovered / statements | Code | Importance | Test idea "
              "| Owners |", "|---|---|---|---|---|---|---|"]
    for area in areas:
        code = "<br>".join(f"{path} ({info['uncovered']})" for path, info in area["files"])
        owners = ", ".join(f"{o.get('github', '')} ({o.get('reason', '')})"
                           for o in area.get("owners", []))
        lines.append(
            f"| **{triage.table_cell(area.get('title', ''))}**<br>"
            f"{triage.table_cell(area.get('feature', ''))} "
            f"| {area['module']} | {area['uncovered']} / {area['stmts']} "
            f"| {triage.table_cell(code)} "
            f"| {triage.table_cell(area.get('importance', ''))} "
            f"| {triage.table_cell(area.get('test_idea', ''))} "
            f"| {triage.table_cell(owners)} |")
    skipped = answer.get("skipped", [])
    if skipped:
        lines += ["", "Left out as out of evetest's reach:", ""]
        lines += [f"- **{triage.table_cell(s.get('title', ''))}**: "
                  f"{triage.table_cell(s.get('reason', ''))}" for s in skipped]
    lines += ["", "### Message posted to Slack", ""] + message + [""]
    return "\n".join(lines)


def cmd_render(args):
    """The render subcommand."""
    if not triage.COMMIT_SHA.fullmatch(args.commit):
        sys.exit(f"--commit is not a commit SHA: {args.commit!r}")
    with open(args.triage, encoding="utf-8") as src:
        answer = triage.redact_answer(json.load(src))
    if args.triage_out:
        with open(args.triage_out, "w", encoding="utf-8") as out:
            json.dump(answer, out, indent=1)
    with open(args.summary, encoding="utf-8") as src:
        modules = json.load(src)["modules"]
    if args.incomplete:
        args.incomplete = re.sub(r"[^\w .-]", "", args.incomplete)[:80]
    args.missing_suites = re.findall(r"[\w-]+", args.missing_suites)
    args.team = triage.load_team(args.team) if args.team else {}
    areas = resolve_areas(answer, load_functions(args.functions), args.areas, args.kube_init_areas)
    title = f"Evetest coverage triage: {args.branch}" + (" (incomplete)" if args.incomplete else "")
    with open(args.slack_out, "w", encoding="utf-8") as out:
        parts = message_parts(triage.SlackFormat, args, areas, answer, modules)
        json.dump(triage.slack_payload(title, *parts,
                                       triage.slack_link(args.details_url, "triage details")), out)
    message = triage.markdown_message(
        title, *message_parts(triage.MarkdownFormat, args, areas, answer, modules))
    with open(args.markdown_out, "w", encoding="utf-8") as out:
        out.write(markdown_report(args, areas, answer, modules, message))


def main():
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    cmd = sub.add_parser("parse")
    cmd.add_argument("--profile", required=True, help="go tool covdata textfmt output")
    cmd.add_argument("--src", required=True, help="checkout of the profiled commit")
    cmd.add_argument("--out", required=True,
                     help="output directory for functions.tsv, files.tsv, packages.tsv "
                          "and summary.json")
    cmd.set_defaults(func=cmd_parse)

    cmd = sub.add_parser("render")
    cmd.add_argument("--triage", required=True, help="Claude's structured output")
    cmd.add_argument("--triage-out", default="",
                     help="output: Claude's structured output with secret-like strings redacted")
    cmd.add_argument("--functions", required=True, help="functions.tsv from parse")
    cmd.add_argument("--team", default="", help="team members who may be tagged")
    cmd.add_argument("--summary", required=True, help="summary.json from parse")
    cmd.add_argument("--areas", type=int, default=10, help="report at most this many areas")
    cmd.add_argument("--kube-init-areas", type=int, default=3,
                     help="of which this many are reserved for kube-init")
    cmd.add_argument("--repo", required=True, help="owner/name")
    cmd.add_argument("--branch", required=True)
    cmd.add_argument("--commit", required=True, help="the profiled commit")
    cmd.add_argument("--run-url", default="", help="the nightly run that collected the coverage")
    cmd.add_argument("--run-number", default="?")
    cmd.add_argument("--run-date", default="?")
    cmd.add_argument("--missing-suites", default="",
                     help="space-separated suites of the run that uploaded no coverage")
    cmd.add_argument("--coverage-url", default="", help="the line-by-line coverage report")
    cmd.add_argument("--details-url", default="", help="this triage run")
    cmd.add_argument("--slack-out", required=True, help="Slack webhook payload (JSON)")
    cmd.add_argument("--markdown-out", required=True)
    cmd.add_argument("--incomplete", default="",
                     help="why Claude did not finish; reported instead of the areas")
    cmd.set_defaults(func=cmd_render)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
