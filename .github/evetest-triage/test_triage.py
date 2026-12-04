#!/usr/bin/env python3
# Copyright (c) 2026, Zededa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for triage.py: python3 -m unittest discover -s .github/evetest-triage"""

import argparse
import contextlib
import io
import base64
import os
import tempfile
import unittest

import triage

LEDGER = """# Nightly ledger

## [2026-12-07 -- 0.0.0-master-abcdef1 (run #9)](https://github.com/o/r/actions/runs/1)

[Full report](https://example.org/runs/9/)

### SuiteA: failure analysis

#### TestOne

##### Failure

```
boom
```

##### Claude's conclusion

Something broke.

#### Root cause

The real reason.

#### TestTwo

##### Failure

```
#### not a heading, inside a fence
```

##### Claude's conclusion

Other.
"""


def make_issue(**fields):
    """A reported issue as render() builds it, with the given fields set."""
    rec = {"id": "r9-1", "date": "2026-12-07", "run": 9, "eve_commit": "abcdef1",
           "allure_url": "https://example.org/a", "report_url": "", "run_url": ""}
    issue = {"title": "a bug", "summary": "it breaks", "category": "eve",
             "verdict": "reported", "recs": [rec], "first": rec, "latest": rec,
             "week_runs": 1, "history_runs": 2}
    issue.update(fields)
    return issue


def make_context():
    """A render context for the tests."""
    args = argparse.Namespace(repo="o/r", history_days=30, today="2026-12-08",
                              pages_url="", ledger_url="", run_url="R", incomplete="")
    team = {"alice": {"github": "alice", "slack": "U1"}}
    return triage.Context(args=args, team=team, window_start="2026-12-01", ledger_start_run=1)


class ParseTest(unittest.TestCase):
    """parse_ledger"""

    def test_records(self):
        """One record per test, with the run's commit."""
        recs = triage.parse_ledger(LEDGER)
        self.assertEqual([r["test"] for r in recs], ["TestOne", "TestTwo"])
        self.assertEqual([r["id"] for r in recs], ["r9-1", "r9-2"])
        self.assertEqual(recs[0]["eve_commit"], "abcdef1")
        self.assertEqual(recs[0]["report_url"], "https://example.org/runs/9/")

    def test_subheading_stays_in_conclusion(self):
        """A '#### ' subheading not followed by '##### Failure' is no test."""
        recs = triage.parse_ledger(LEDGER)
        self.assertIn("The real reason.", recs[0]["conclusion"])
        self.assertIn("#### not a heading", recs[1]["failure"])

    def test_index_columns(self):
        """A tab in a failure or conclusion does not add an index.tsv column."""
        ledger = LEDGER.replace("boom", "boom\there").replace("The real reason.", "a\tb")
        with tempfile.TemporaryDirectory() as tmp:
            paths = {name: os.path.join(tmp, name) for name in ("ledger", "records", "index")}
            with open(paths["ledger"], "w", encoding="utf-8") as out:
                out.write(ledger)
            with contextlib.redirect_stdout(io.StringIO()):
                triage.cmd_parse(argparse.Namespace(**paths, no_allure=True))
            with open(paths["index"], encoding="utf-8") as src:
                rows = [line.rstrip("\n").split("\t") for line in src]
        self.assertEqual([len(row) for row in rows], [5, 5])
        self.assertEqual(rows[0][3:], ["boom here", "a b"])


class SlackTest(unittest.TestCase):
    """slack_payload and the message parts"""

    def test_block_limit(self):
        """Too many bugs end in a pointer, never in a lone group heading."""
        bugs = [f"• bug {i}" for i in range(60)]
        for groups in ([("*EVE bugs*", bugs)], [("*EVE bugs*", bugs[:45]), ("*Tests*", bugs[45:])]):
            payload = triage.slack_payload("title", "intro", groups, "_footer_", "link")
            texts = [b["text"]["text"] for b in payload["blocks"] if b["type"] == "section"]
            self.assertLessEqual(len(payload["blocks"]), triage.MAX_SLACK_BLOCKS)
            self.assertTrue(texts[-1].startswith("…and "), texts[-1])
            shown = sum(1 for text in texts if text.startswith("• "))
            self.assertEqual(shown + int(texts[-1].split()[1]), 60)

    def test_group_headings_only_when_both(self):
        """Group headings appear only when both EVE bugs and test problems do."""
        ctx = make_context()
        _, groups, _ = triage.message_parts(triage.SlackFormat, ctx, [make_issue()], [])
        self.assertEqual([heading for heading, _ in groups], [None])
        both = [make_issue(), make_issue(category="test")]
        _, groups, _ = triage.message_parts(triage.SlackFormat, ctx, both, [])
        self.assertEqual([heading for heading, _ in groups], ["*EVE bugs*", "*Test problems*"])

    def test_incomplete(self):
        """A triage Claude did not finish is reported as such, without issues."""
        ctx = make_context()
        ctx.args.incomplete = "error_max_budget_usd"
        intro, groups, footer = triage.message_parts(triage.SlackFormat, ctx, [make_issue()], [])
        self.assertIn("did not finish (error_max_budget_usd)", intro)
        self.assertIn("<R|triage details>", intro)
        self.assertEqual((groups, footer), ([], None))

    def test_untrusted_fields_cannot_inject_markup(self):
        """Claude's text is escaped and a bad commit or number is dropped."""
        issue = make_issue(
            title="<!channel> x", summary="<https://evil.example|y>",
            introduced_by={"commit": "x|y> <!channel> <https://evil.example|z", "reason": ""},
            tracking_issues=[{"number": "1> <!here", "reason": ""}],
            fix_prs=[{"number": 7, "reason": "", "confidence": "high"}],
            owners=[{"github": "alice", "reason": ""}, {"github": "mallory", "reason": ""}])
        line = triage.bug_line(triage.SlackFormat, issue, make_context())
        self.assertNotIn("<!", line)
        self.assertNotIn("<https://evil", line)
        self.assertNotIn("introduced by", line)
        self.assertNotIn("Tracked in", line)
        self.assertIn("<https://github.com/o/r/pull/7|#7>", line)
        self.assertIn("<@U1>", line)
        self.assertNotIn("mallory", line)

    def test_valid_commit_is_linked(self):
        """A plain SHA becomes a commit link."""
        issue = make_issue(introduced_by={"commit": "0123456789abcdef", "reason": ""})
        line = triage.bug_line(triage.SlackFormat, issue, make_context())
        self.assertIn("<https://github.com/o/r/commit/0123456789abcdef|012345678>", line)


class RedactTest(unittest.TestCase):
    """redact_answer"""

    def test_secrets_are_redacted(self):
        """Token formats, webhooks and encoded keys are replaced."""
        key = "sk-ant-api03-" + "Ab1_" * 20
        for leak in (key, base64.b64encode(key.encode()).decode(), key.encode().hex(),
                     "ghs_" + "a1B2" * 9, "github_pat_11ABCDEFG0123456789_abcdefgh",
                     "xoxb-1234-5678-abcdef", "https://hooks.slack.com/services/T0/B0/XX"):
            issue = {"summary": f"x {leak} y", "records": ["r1"]}
            answer = triage.redact_answer({"issues": [issue]})
            self.assertNotIn(leak, answer["issues"][0]["summary"])
            self.assertEqual(answer["issues"][0]["records"], ["r1"])

    def test_ordinary_text_is_kept(self):
        """Code paths, SHAs, URLs and kernel stacks are not secrets."""
        for text in ("commit 7deefd73b9e4c5f1a2b3c4d5e6f708192a3b4c5d in pkg/pillar/cmd/x.go:120",
                     "https://lf-edge.github.io/eve/test/master/#suites/55589ebc50d8ac4f/4b/",
                     "switchdev_deferred_process_work/intel_iommu_tlb_sync/virtnet_poll"):
            self.assertEqual(triage.redact_answer(text), text)


if __name__ == "__main__":
    unittest.main()
