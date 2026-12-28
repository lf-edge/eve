# EVE CI/CD infrastructure

EVE development happens on GitHub and we use GitHub's Actions as the core of our CI/CD infrastructure.
Within GitHub actions we try to do as much as possible with the stock Github ubuntu image
(which as of December, 2020 is `ubuntu-20.04`) VM that gets instantiated from scratch every time
jobs need to run as part of a given action. However, since we also have to produce ARM builds,
we have a hosted runner tagged `ARM64` that we use for subset of the actions. EVE uses a standard
OCI Registry (currently on [Docker HUB](https://hub.docker.com/r/lfedge/eve)) to store all of
its CI/CD build artifacts.

Definitions of EVE CI/CD actions are available under [.github/workflows](../.github/workflows) folder
and they currently include:

* [Publish](https://github.com/lf-edge/eve/actions?query=workflow%3APublish) publishes various EVE build artifacts into an OCI Registry
* [Pulls](https://github.com/lf-edge/eve/actions?query=workflow%3APRs) manages pull requests
* [Apache Yetus](https://github.com/lf-edge/eve/actions?query=workflow%3A%22Apache+Yetus%22) runs static, lint-like [Apache Yetus](http://yetus.apache.org/) checks on EVE
* [evetest PR and nightly](#evetest) run the [evetest](../evetest/README.md) integration tests on self-hosted runners, and the [weekly triage](#weekly-triage) reports the EVE bugs they keep finding
* [Claude Code](https://github.com/lf-edge/eve/actions?query=workflow%3A%22Claude+Code%22) and [Claude Security Review](https://github.com/lf-edge/eve/actions?query=workflow%3A%22Claude+Security+Review%22) review pull requests with Claude
* [PR Event](https://github.com/lf-edge/eve/actions?query=workflow%3A%22PR+Event%22) triggers the pull request automation that needs secrets or write access

Since EVE community generally frowns on branch-heavy development most of the descriptions below
will only apply to the master branch (unless stated otherwise).

## Publish

This is the only action that uses both x86 and ARM64 runners. It runs on pushes to the `master`,
`x.y` and `x.y-stable` branches and on release tags (`x.y.z`, `x.y.z-lts` and `x.y.z-rcN`), and
pushes EVE's packages and images into EVE's OCI Registry repositories. Their tags are set by EVE's
top-level Makefile:

* Packages (`lfedge/eve-<pkg>`) are pushed under a source-derived tag, the linuxkit git tree hash
  of the package (e.g. `lfedge/eve-pillar:b8c0b1813a7819ee9eefdc77f1883da5613e7017`). It changes
  only when the package's source changes, so a build reuses every package whose tag is already in
  the registry. Branch builds add no other tag. A release tag build also gives the packages it
  pushes the release tag, which linuxkit takes from the git tag on HEAD.
* The EVE image (`lfedge/eve`) and its sources (`lfedge/eve-sources`) are pushed under
  `<version>-<hv>`, where `<version>` is the release tag or `0.0.0-<branch>-<git sha>`, and under
  `<release name>-<hv>`, where the release name is `snapshot` on `master`, the branch name on `x.y`
  and `x.y-stable`, and the tag on a release tag (e.g. `lfedge/eve:snapshot-kvm`). The release name
  gets `-<platform>` for platforms other than `generic`. No tag omits `-<hv>`; the ones in the
  registry that do are stale.

Tags without an `-<arch>` suffix are multi-arch indexes. Publish does not push `latest` tags; the
ones in the registry are stale.

## Pulls

Pulls is, effectively, a much more constrained version of the Publish action. The reason it needs
to be constrained is that it triggers on any pull request submitted to the master branch and that
may include anonymous pull requests containing malicious code in them. Builds triggered by this
action do NOT deposit artifacts into the regular OCI registry. The EVE container images they
build are uploaded as workflow artifacts only. When evetest runs for the pull request, it copies
them to a repository of their own, `ghcr.io/lf-edge/eve-pr`, for the evetest brokers, see
[Registry for PR images](#registry-for-pr-images).

For the same reasons, Pulls action only runs on x86 runner since even GitHub itself strongly
discourages running anything that gets triggered by pull requests on hosted runners (which
is what our ARM64 runner is). This, in turn, may result in pull requests that end up breaking
our ARM buils but that seems to be rare enough of an event for now.

## Apache Yetus

This action runs on x86 runner only, since Yetus doesn't need to have an ARM64 run.

It gets triggered on PRs submitted to the master branch, the release branches (`x.y` and `x.y-stable`)
and `feature/*` branches. We do NOT run it on tags (releases).

It may be marginally useful to run Yetus on updates to the master itself, but Yetus in its full
glory will generate too much feedback and the incremental updates are already covered by Yetus
triggering on pull request submissions.

## evetest

Integration testing is done by [evetest](../evetest/README.md). An evetest run boots real EVE device
VM(s) plus an SDN VM per test, which is much heavier than a unit test, therefore the tests are run on
self-hosted runners instead of GitHub hosted ones.

### Infrastructure

The tests run on one or more Proxmox VE hosts, using evetest's
[Distributed deployment mode](../evetest/README.md#distributed-mode): the evetest container runs on a
runner and the EVE and SDN VMs are created directly on the hypervisor by a broker, instead of being nested
inside the runner. Every host runs:

* a **broker VM** (`evetest-broker`), which talks to the Proxmox API and creates/destroys the EVE and SDN
  VMs on demand,
* one or more thin **GitHub runner VMs**, which only run the evetest container (the Go test binary and
  the Adam controller) and talk to the broker over gRPC. The workload itself runs directly on the
  hypervisor, not nested inside the runner.

A host is set up in two scripted steps, see `evetest/deploy/proxmox`: `make -C evetest proxmox-broker-installer`
produces a self-contained installer for the broker VM, and `gh-runner-installer.sh` adds a runner VM
registered against the repository. Runner VMs share a label, so a workflow can pick any free one.

### Execution model

Tests are parallelized across test suites, not within one: each suite is a job of a matrix, which
GitHub fans out across all free runners, one suite per runner at a time (`fail-fast` is off, one failing
suite never cancels the others). The throughput therefore scales with the number of runner VMs.

### PR workflow

[PR Gate](../.github/workflows/pr-gate.yml) decides when evetest may start for a pull request. It runs
when the `PR build` workflow completes and when a review is submitted, and requires that the generic
amd64 EVE build of every flavor that the base branch tests (see
[CI settings of a branch](#ci-settings-of-a-branch)) has succeeded (it reports "pending" while one is
still running, and runs again once the build completes), and that the PR is approved or a CODEOWNER
requested the run with a `/evetest` comment. The result is published as the `Ready for evetest`
commit status.

[evetest-pr.yml](../.github/workflows/evetest-pr.yml) then:

1. resolves the PR and the EVE version of the build, skips itself if the same commit is already being tested
   (or is no longer the PR head), and cancels evetest runs of older commits of the same PR,
2. discovers all suites and tests (`make -C evetest list-tests`),
3. lets Claude read the PR diff, description and commits and select which suites and tests are safe to
   skip (what the diff cannot affect, and redundant near-duplicates); a CODEOWNER can force everything
   with `/evetest all` or select tests with `/evetest <name>...`,
4. copies the EVE images of the build, one per flavor that the base branch tests, in parallel, from
   its artifacts to the [registry for PR images](#registry-for-pr-images), from which each broker
   pulls them the first time a test needs them; if a copy fails, no suite runs, and their commit
   statuses say so,
5. runs every remaining suite as its own matrix job, reporting a commit status per suite,
6. on a failure, keeps the devices alive (`EVETEST_PAUSE_ON_FAILURE`) while Claude investigates them
   through the evetest CLI (read-only diagnostics), cross-checking the PR diff, the nightly ledger and
   earlier failures of the same run, and then resumes the run,
7. reports: the Go test output is formatted for readability and the failure analysis is published in the
   workflow summary. Claude also judges how likely each failure is related to the PR, and the analysis is
   posted as a PR comment only for failures it considers likely or certainly related.

Tests skipped on a PR are still run by the nightly workflow.

The suites run code of the PR, next to the Anthropic key and GitHub token of the live failure
investigation. So that this code cannot read them, a runner VM has an unprivileged `evetest` user with no
sudo rights, outside the `docker` group, and its own rootless Docker daemon (set up by
`gh-runner-installer.sh`). The suite action wipes that user's home and daemon (`evetest-reset`), gives it a
copy of the PR's `evetest/` and `eve-tools/bpftrace-compiler`, and runs `make evetest` as that user with a
clean environment (`evetest-run`) and with `DOCKER_HOST` pointing at its daemon, which the Makefile mounts
into the evetest container, instead of the root Docker socket. The watcher of the investigation, the CLI
(built from the commit of the workflow, never from the PR) and the secrets stay with the runner user, which
never writes into, changes the owner of or follows a link in the artifact directory that the sandbox collects
in (`/var/lib/evetest-artifacts`): `evetest-collect`, a root helper, copies it into the runner's own artifact
directory with every path component opened without following links, taking only regular files and
directories, and the live investigation works on such a copy. The runner's temporary files of a job live
in `$RUNNER_TEMP`, not in the shared `/tmp`, and `evetest-reset` also removes what the sandbox user
left in `/tmp`, `/var/tmp`, `/dev/shm` and its SysV IPC objects. The suite action uses the
sandbox by default (`sandbox: auto`), for the nightly runs too, and runs as the runner user when the
runner VM has no sandbox or the Makefile of the evetest checkout cannot use its Docker daemon. For a PR,
that Makefile, like the CLI, is the trusted one from the workflow's commit, never the PR's, and it is the
one that starts the containers (`make -f <trusted Makefile> -C <PR's evetest>`), so a PR cannot opt out
of the sandbox by editing its own. What the PR decides is only which images run: the action computes the
content hashes of its evetest and SDN sources with the trusted `content-hash.sh`, takes the Adam version
from its Makefile, and pulls those images or, in the sandbox, builds them with the trusted evetest and
SDN Makefiles and a linuxkit built from the trusted checkout. The PR's `tests/`, `netmodels/`
and `matchers/` are bind-mounted into the evetest container, which is the only place that they run.

evetest superseded [Eden](https://github.com/lf-edge/eden), which earlier ran the integration tests of
PRs and is now obsolete.

### Changing the PR workflow on master

evetest-pr.yml (which the stable branches do not have) and the `workflow_run` leg of PR Gate run from
master for the pull requests into every branch. They also use master's evetest-run-suite, which the
stable branches keep only for their nightly runs. So a change there reaches every stable branch at
once, and nothing on the branch can hold it back. Before merging one, check what it asks of a
stable branch:

* **evetest of the branch.** The Makefile that builds the CLI, lists the suites and tests (its output
  is parsed, tags included) and starts the containers (`make -f <master's evetest/Makefile> -C
  evetest ...`), the `content-hash.sh` that names the images and the CLI (`evetest status`,
  `continue`, `eve collect-info`, `broker ...`) are master's, run over the branch's tree. What the
  branch supplies is its `evetest/` sources: `tests/`, `netmodels/` and `matchers/` (bind-mounted
  into the container), the files that go into the images (`Dockerfile.evetest`, `sdn/vm`, ...) with
  the Adam version in its Makefile (`EVETEST_ADAM_VERSION`, `EVETEST_ADAM_REPO`, read with a strict
  pattern), `eve-tools/bpftrace-compiler`, and what its framework honors: the environment variables
  (`EVETEST_SKIP`, `EVETEST_COLLECT_*`, `EVETEST_PAUSE_*`, `EVETEST_EVE_REPO`, `EVETEST_EVE_VERSION`,
  `EVETEST_OUTPUT_FORMAT`, etc.), the layout of the collected artifacts and the JUnit and coverage
  files, and the test and suite names. A change to master's Makefile or `content-hash.sh` must
  therefore still build, hash and start the evetest of every stable branch; there is no matching
  change to backport, but compare the Makefiles of the branches before merging one.
* **Build of the branch.** The workflows consume what the branch's PR build produces: the artifacts
  `eve-<hv>-<arch>-<platform>` and `eve-version-kvm-amd64-generic` (a version of the form
  `0.0.0-pr<ID>-...`, see build-eve), and the job names `eve (amd64, <hv>, generic)` that PR Gate
  waits for. Which flavors `<hv>` stands for is the branch's to say: its `.github/branch-config.yml`
  tells master the EVE flavors it builds and tests (see [CI settings of a branch](#ci-settings-of-a-branch)).
* **Shared infrastructure.** The brokers and runners are shared by all branches and upgraded
  independently of them: the CLI of an old branch must still speak to the broker that is deployed,
  and a runner label or a Proxmox setup that a change drops is dropped for the stable branches too.
* **PR Gate.** It has two triggers. The `workflow_run` leg (a build completed) runs from master for
  every branch, like evetest-pr.yml. The `pull_request_review` leg (a review submitted) takes
  pr-gate.yml from the pull request, i.e. the base branch's version unless the PR changes it. So the
  gate of a stable branch is partly its own and partly master's: a change to what the gate waits for
  (e.g. the build job names) or writes (the fields of `evetest-run-context.json`, which
  evetest-pr.yml reads) must work with the older pr-gate.yml of every branch.
* **Who may start evetest.** `.github/CODEOWNERS` is read from two branches. PR Gate reads the one
  of the pull request's base branch to recognise a CODEOWNER's `/evetest` comment. rerun-ci.yml
  (an `issue_comment` workflow, so run from master) reads master's to decide who may re-run the gate
  by commenting. A CODEOWNER of a stable branch who is not one on master cannot trigger a run from
  a comment, and vice versa: keep the lists in step.
* **Secrets.** The workflow, the action, the evetest Makefile and the evetest CLI must never come from
  the pull request: they run next to the secrets, or decide whether its code is sandboxed. Keep taking
  them from the commit of the workflow.
* **A new stable branch.** A branch created from master inherits evetest-pr.yml, which never runs
  there (see above), so consider removing it in the new branch, as the existing stable branches did,
  and keep evetest-run-suite and evetest-nightly.yml for its nightly run. If the branch tests more
  EVE flavors than `kvm`, set them in its `.github/branch-config.yml`, see
  [CI settings of a branch](#ci-settings-of-a-branch).

A `workflow_run` workflow runs only from the default branch, so a change can be tried only after it
is merged, or in a fork of the repository, whose default branch runs it.

### Registry for PR images

GitHub serves workflow artifacts at a few MB/s per connection (about 1 MB/s measured on a broker
host), so a broker took tens of minutes to get the EVE images of a PR build from its artifacts.
Instead, evetest-pr.yml copies the EVE images of a build to `ghcr.io/<owner>/eve-pr` (`ghcr.io/lf-edge/eve-pr`
for lf-edge/eve), at most once per commit, tagged `<version>-<hv>-<arch>`, where `<version>` is
`0.0.0-pr<ID>-<git describe>` of the build (e.g. `ghcr.io/lf-edge/eve-pr:0.0.0-pr12345-1a2b3c4d-kvm-amd64`
is the kvm/amd64 EVE image of a commit of Pull Request 12345), and each broker pulls them the first
time a test needs them. From one well-connected host, ghcr.io delivered 32 MB/s over one connection.
The nightly run with coverage collection copies its `COVER=y` images there too, with its run ID in
place of the pull request number. The build's `eve-bpftrace` package goes there as
`<version>-bpftrace-amd64`: `TestVGAPassthroughNoHostAccess` compiles its tracer with
`eve-tools/bpftrace-compiler`, which pins an `eve-bpftrace` image that only master's Publish workflow
pushes, so a pull request that changes `pkg/bpftrace` would otherwise test against an image that does
not exist yet. Nothing else is deposited there.

The package is public, so pulling from it takes no credentials: a broker needs only network access to
`ghcr.io` and `pkg-containers.githubusercontent.com`, which serves the image layers, and a runner that
needs an image itself (e.g. an EVE upgrade target) pulls it, or gets it from the broker. The
workflows need no secret either: their `GITHUB_TOKEN` gets `packages: write` in the jobs that copy
(`relay-eve-images` in evetest-pr.yml, `relay-cover-eve-images` in evetest-nightly.yml) and in the
cleanup below. Only builds of pull requests that the [PR Gate](#pr-workflow) let through, i.e. approved
ones or ones a CODEOWNER asked for, are copied.

evetest-pr.yml runs from master for the pull requests into every branch, and takes evetest-run-suite
from the same commit of master. A stable branch keeps its own evetest-run-suite for its nightly run
only. Its `evetest/` (make targets, CLI, environment variables, output) and its build (artifact
names, `eve-version`) must work with master's. It copies only the EVE flavors that the base branch
tests, see [CI settings of a branch](#ci-settings-of-a-branch).

Nothing needs to be set up beforehand. The first copy creates the package and links it to the
repository, which gives the repository's workflows the rights to push and delete versions. The
package must be public, so that the brokers can pull without credentials. GitHub documents a new
package as private, but one that a workflow of a public repository created came out public in a test
in a personal account. After each copy, the relay reads the image back without credentials, as a
broker does, and fails with an error saying so if it cannot; an owner of the organization then makes
the package public once (package settings, "Danger Zone", "Change visibility"; a public package cannot
go private again). Do not create the package by hand, e.g. by a copy to try it out: it would not be
linked to the repository, whose workflows could then neither push nor delete until the repository is
given the Admin role under "Manage Actions access" in the package settings.

Every broker host should pull from ghcr.io at about 4 MB/s or more: a test's `BuildImage` call waits at
most 20 minutes, in which the broker must pull the eve-k image (about 4.4 GB). A broker keeps pulling
after a test gives up, for the tests after it, but the test that gave up fails.

The images are deleted by [evetest-pr-images-cleanup.sh](../tools/evetest-pr-images-cleanup.sh):

* a pull request's images of earlier commits, after each copy attempt, successful or not, unless the
  pull request has moved on to a newer commit meanwhile: by then the evetest runs of those commits
  have been cancelled;
* every six hours ([evetest-pr-images-cleanup.yml](../.github/workflows/evetest-pr-images-cleanup.yml)),
  the images of pull requests that are closed, or that have seen no activity for 14 days and were not
  copied in that time either, the nightly's `COVER=y` images 14 days after they were copied, and
  untagged images older than a day. Whatever starts an evetest run (a push, a review, a `/evetest`
  comment) updates the pull request, so no new run is using what this deletes; a later run copies the
  images again. An image whose pull request cannot be looked up at the time is kept for a later sweep.

Re-running the failed jobs of a run whose images were deleted since (the pull request has a newer
commit, was closed or has been idle for 14 days) fails for want of the images on a broker that has
not pulled them yet; start a new run (`/evetest`) instead.

### Nightly workflow

[evetest-nightly.yml](../.github/workflows/evetest-nightly.yml) runs every suite (no filtering) on the tip
of master and of all active LTS branches, using the latest published `lfedge/eve` image. Once a week the
run is done with coverage collection enabled: it builds a `COVER=y` image from HEAD instead, which it
copies to the [registry for PR images](#registry-for-pr-images) for the brokers. It runs the
suites in parallel like the PR workflow, with the same live failure investigation, and then:

* merges the JUnit results of all suites into an Allure report, carrying the pass/fail history of the
  previous runs forward, to show trends and flaky tests,
* appends the failures, with their root cause analysis, to the nightly ledger, which the live
  investigations consult to tell known issues from new ones,
* in a run with coverage collection, merges the Go coverage counters of all suites into one HTML coverage
  report (see [CODE-COVERAGE.md](CODE-COVERAGE.md)),
* publishes all of the above to the GitHub Pages of the repository (the `gh-pages` branch).

For a branch `<branch>` (e.g. `master`) the results are published at:

* Allure report: `https://lf-edge.github.io/eve/test/<branch>/`
  ([master](https://lf-edge.github.io/eve/test/master/))
* Coverage report: `https://lf-edge.github.io/eve/test/<branch>/coverage`
  ([master](https://lf-edge.github.io/eve/test/master/coverage))
* Nightly ledger: `https://github.com/lf-edge/eve/blob/gh-pages/test/<branch>/NIGHTLY-LEDGER.md`
  ([master](https://github.com/lf-edge/eve/blob/gh-pages/test/master/NIGHTLY-LEDGER.md))

### Weekly triage

[evetest-triage.yml](../.github/workflows/evetest-triage.yml) runs every Monday, and on demand, and posts
to Slack the EVE bugs and the mistakes in the tests themselves that keep failing the nightly runs, so
that someone picks each of them up. Its scripts and Claude's instructions are in
[.github/evetest-triage](../.github/evetest-triage). It:

1. splits the nightly ledger of the branch into one record per failing test occurrence, with the failure
   message and the live investigation recorded for it, and links each record to its test case in that
   run's Allure report, or to the suite job's run summary when the report lacks it,
2. lets Claude group the failures of the past week into issues, one per root cause, attach the older
   occurrences of each, and classify each issue as an EVE bug, a test problem (the test expects
   something EVE is not supposed to do, checks it wrongly, or has too short a timeout), an
   infrastructure or evetest harness problem, or unclear,
3. for each recurring EVE bug and test problem, lets Claude look for a GitHub issue that reports it
   and a PR that likely fixes it, among the open ones and those closed or merged in the past 7 days,
   and pick up to two owners from the team with `git blame`/`git log`,
4. computes occurrence counts, first-seen dates and links from the records themselves rather than from
   Claude's answer, and keeps an EVE bug or test problem only if it failed in the past 7 days and in at
   least 2 nightly runs within 30 days, so a one-off failure is ignored until it happens again,
5. posts those, grouped into EVE bugs and test problems, to Slack as a single message titled with the
   branch, and lists every issue, filtered ones included with the reason, in the workflow summary.

The title of a posted bug starts with the first of these tags that applies, or with none for a known
bug that nobody is addressing:

* ✅ `[fixed]`: a PR that very likely fixes it was merged, and no failing run included the merge,
* 👀 `[in-review]`: a PR that very likely fixes it is open,
* 🚧 `[in-draft]`: such a PR is open, but still a draft,
* 🆕 `[new]`: none of its failures belongs to a bug of the last report posted for the branch. That report
  is read from the artifact of its workflow run, so nothing is tagged 🆕 `[new]` once it has expired.

For master only (it is skipped for other branches), a second job of the workflow reviews the coverage
of the latest nightly run with coverage collection, which runs on Sunday nights. It:

1. downloads the merged coverage of all suites (the run's `overall-coverage` artifact, pkg/pillar and
   pkg/kube/kube-init) and totals the statements per function, file and package, leaving out generated
   code,
2. lets Claude read the least covered code, with the docs and the evetest tests, in a checkout of the
   commit the coverage was collected from, and name the features of EVE it implements, leaving out code
   that evetest cannot reach (e.g. hardware the VMs do not have), suggest an evetest test for each, and
   pick up to two owners from the team who know that code best,
3. computes each feature's uncovered and total statements from the functions Claude names, and posts
   the 10 features with the most uncovered code to Slack, 3 of them reserved for kube-init, whose
   features are smaller than pillar's, with links to that code at the commit.

Claude reads text anyone can write, such as issue and PR bodies, so it is locked down against prompt
injection ([claude/action.yml](../.github/evetest-triage/claude/action.yml)): it only gets read-only
tools and a read-only GitHub token, its file tools only read the checkout and the triage data, its shell
commands run in Claude Code's sandbox with network access to GitHub only, without the Anthropic API key
in their environment and without access to the job's private files
([settings.json](../.github/evetest-triage/settings.json)), anything in its answer that looks like a
secret is redacted before the answer is published, and it never sees the Slack webhook or the team's
Slack member IDs. The workflow needs these repository secrets:

* `ANTHROPIC_API_KEY`, shared with the PR and nightly workflows,
* `EVETEST_TRIAGE_SLACK_WEBHOOK`: the incoming webhook of a Slack app, which also selects the channel.
  Without it the workflow only writes the workflow summary,

and the repository variable `EVETEST_TRIAGE_TEAM`: everyone who may be tagged, as
`{"members": [{"github": "<github-login>", "slack": "<slack-member-id>"}]}` (the member ID is under
"Copy member ID" in the person's Slack profile). Without it nobody is tagged. The workflow summary names
people by GitHub login; only the Slack messages use the member IDs.

When run by hand, `dry-run` writes the messages to the workflow summary without posting them, `report`
selects the failure triage, the coverage triage or both, and the other inputs select the branch, the time
windows, the recurrence threshold, the number of coverage areas and of those reserved for kube-init, how
old the coverage may be, the model and a spend cap. If Claude stops before answering, for example at the
spend cap, the job posts a short "incomplete" message with the reason instead of its report, and fails.
The coverage job also fails when no nightly run of master collected coverage in the past 7 days.
Nightly runs usually end as failed because some tests fail, so the coverage job does not require a
successful run. Instead it names the suites of the run that uploaded no coverage, both in the message and
to Claude, which then does not report code that only those suites exercise.

Each job first runs the unit tests of the triage scripts, which can also be run locally with
`python3 -m unittest discover -s .github/evetest-triage`.

## Claude reviews

Two workflows review pull requests with Claude and post the result as a PR review from
`github-actions[bot]`:

* **Claude Code** reviews the code: bugs, quality, security and performance.
* **Claude Security Review** runs the audit of
  [claude-code-security-review](https://github.com/anthropics/claude-code-security-review)
  and posts each finding as an inline comment.

Both run automatically once, when a pull request into master is opened or marked ready for
review, if its author has write or triage access to the repository. Draft pull requests are
skipped, and so are pull requests into other branches, mostly backports of changes already
reviewed on master. Later pushes do not start a review: once a pull request has a review from
each workflow, only a comment on its Conversation tab that starts with `@claude` starts both
reviews again (a comment on a line of code does not work). Anyone with write or triage access
can ask, on a pull request into any branch. The pull request's author can ask too if GitHub
counts them as a contributor (a member, a collaborator or someone with a merged commit), once for
each commit they push. Other comments are ignored.

The code review reads the pull request's conversation first, including its own earlier reviews,
so it does not raise the same points again and takes the reviewers' and the author's remarks into
account. When an `@claude` comment asks a question, the review answers it at the top.

The reviews run after the `PR Event` workflow, as described below. Claude runs with a read-only
token and returns its review as data, and a separate job without secrets posts it.

These runs belong to master's commit, so they do not appear among the pull request's checks.
Instead, each review sets a commit status on the pull request's head, `Claude Review` or
`Claude Security Review`: pending while it runs, then success, or error if it failed or timed
out, linking to the run.

The security review posts a review even when it has no findings, and does not post a finding again
when one of the same category was already posted near the same line. It audits the pull request's
diff without `vendor/`. When that diff is too long for one prompt, it posts nothing and sets the
status to success with "Not audited", so the next push tries again.

## Pull request automation

Pull requests come from forks, and a `pull_request` run on a fork gets neither secrets nor a token
that can write, while GitHub blocks `pull_request_target` in public repositories. So the `PR Event`
workflow only runs on `pull_request` (opened, pushed to, reopened, ready for review) and does
nothing else. The workflows that need secrets or write access run after it on `workflow_run`, from
the master branch:

* the Claude reviews above;
* **Request Code Owners Review**, which requests reviews from the owners in the base branch's
  `.github/CODEOWNERS` of every path the pull request changes, except its author;
* **Close PRs from master**, which closes pull requests opened from a `master` or `main` branch
  and explains how to open one from a feature branch instead.

They trust nothing from the `PR Event` run and look the pull request up again. A `pull_request` run
uses the workflows of the branch the pull request targets, so code owners are only requested on a
pull request into a stable branch if that branch has the `PR Event` workflow.

GitHub holds the `PR Event` run of a pull request from an author outside the `lf-edge` organization
until a maintainer approves it, and everything that runs after it waits too: code owners are
requested once the run is approved. **Close PRs from master** therefore also runs every 30 minutes
and checks every open pull request.

## CI settings of a branch

The workflows that run from master for the pull requests into every branch cannot tell from their
own files what the base branch of a pull request builds and tests, which differs between master and
the stable branches. Each branch therefore declares that in its
[.github/branch-config.yml](../.github/branch-config.yml), which they read from the base branch with
master's [branch-config.sh](../tools/branch-config.sh). The script documents every setting and its
default, fills in the defaults for a branch without the file and rejects an unknown setting or
value. The settings are:

* `evetest.hypervisors`: the EVE flavors (`kvm`, `k`) that the evetest suites of the branch test,
  `[kvm]` by default. The [PR Gate](#pr-workflow) waits for the generic amd64 EVE build of each,
  and evetest-pr.yml copies those images to the [registry for PR images](#registry-for-pr-images).

A change to the file takes effect for the pull requests into the branch once it is merged. On a pull
request into master that changes the file or the script, the Check Branch Config workflow
([branch-config-check.yml](../.github/workflows/branch-config-check.yml)) tests the script and checks
the file. If the settings of a base branch cannot be read, the PR Gate reports an error on
`Ready for evetest`. If evetest-pr.yml fails before it reports the suites, for that or another
reason, it reports an error on an `Evetest` commit status, which a later run clears once it reports
the suites of the commit.

## Maintaining Dockerfile Versions

The Dockerfiles get out of date because they use base OS images that are periodically updated.
It is important to stay up-to-date in general for bug fixes and security updates,
but sometimes the Dockerfiles must be updated immediately when the OS image
removes a version of a package.

### Dockerfile Version Updates with Dependabot

GitHub provides a feature called **Dependabot** that fixes several kinds of out of date versions
including the OS images in Dockerfiles. The limitation is that it only updates the base OS image,
not the package versions in the apk add command, so it can only be used in EVE packages that do not
hardwire package versions.

Dependabot has two independent features, and lf-edge/eve uses only one of them:

* **Security updates** are enabled in the repository settings. Dependabot opens PRs
  against master for dependencies with a known vulnerability (Go modules, Python
  packages, etc.). These are reviewed and merged like any other PR, and backported
  to stable branches as needed.
* **Version updates** of Dockerfile base images are configured in
  `.github/dependabot.yml.disabled` but are not enabled in lf-edge/eve.
  Instead use them in user forks and let Dependabot create its PRs there.
  Then the user can cherry-pick the version changes, test, tweak, squash, and submit
  their own PR to lf-edge.

To use Dependabot version updates in a user fork:

* rename `.github/dependabot.yml.disabled` to `.github/dependabot.yml` and push to master
* open: Insights -> Dependency graph -> Dependabot
* re-run by: modify `.github/dependabot.yml`, push to master
* review generated PRs
* cherry-pick from dependabot/docker/* branches

### ver-update to List Package Versions

Dependabot will not help in EVE packages that use hardwired apk package versions.
Updating them is a manual process.
The hard part is finding the out of date versions and knowing what to replace them with.
That part can be done automatically with the scripts in build-tools/ver-update.
The main steps are:

```bash
cd build-tools/ver-update
make clean
make
grep pkg/my-pkg out-alp-ver-diff
```

It can generate the versions to change using different base OS versions.
That version is specified by ALP_BASE_OS in Makefile.
