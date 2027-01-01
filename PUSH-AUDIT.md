Thanks for your work on this. I appreciate it. Some final
checks before I push.

## How to use this template

The pre-push audit splits into two waves:

**Wave 1 — mechanical.** Build verification, lint, test
suite, and the parts of style conformance that grep can
answer. Wrapped in a single shell script so it runs as
one tool approval. Always run wave 1 first; wave 2 is
only worth spending on if wave 1 passes.

**Wave 2 — judgment.** Code-quality, test-coverage,
documentation, and security review. Some of this is
mechanical (TODO/FIXME grep, raw print() scan, broad
except clauses) and is wrapped in a second script; the
rest needs sub-agents to read code and apply judgment.
The four judgment agents are independent and can be
spawned in parallel.

The management session reviews all findings, fixes any
issues, and confirms the push.

**Note:** Both scripts already exist, at
`tools/audit/wave1.sh` and
`tools/audit/wave2-mechanical.sh`. They were adapted from
`shakenfist/ryll/tools/audit/`, with the lint and test
gates moved from cargo to tox and the style greps made
Python-flavoured. Run them, do not re-derive them.

<!-- shared-block: audit-range-rule v1 -->
Audit range (shared block; do not edit -- the canonical copy lives
in shakenfist/development at
`templates/shared-blocks/audit-range-rule.md`):

- Fetch first. The default range runs from the remote-tracking
  default branch to `HEAD`, with three dots. Never diff against a
  local branch: a stale one silently adds other people's work to the
  audit.
- Write each command's range as
  `"${AUDIT_RANGE:-origin/<default-branch>...HEAD}"`, with this
  repository's default branch spelled out. A bare `$AUDIT_RANGE`
  that is unset leaves `git diff` comparing the working tree with
  the index, which is empty on a clean checkout, so every check
  passes over nothing.
- Work that has already landed is outside the default range. Audit
  it from its recorded landings: `<sha>^1..<sha>` for a merge
  commit, `<first>^..<last>` for commits that landed directly. Read
  several landings one at a time and pool the findings, or read the
  union of their diffs. Never use one span from the first landing to
  the last: it also holds unrelated work.
- A sub-agent's shell inherits nothing. Give every reviewer the
  resolved range, or a patch file made from it, including when
  another document sends a reviewer to a brief in this file.
- Every review reports the insertions and deletions it read. An
  empty diff, or totals that do not match the range, means the work
  was not audited, not that it passed.
<!-- shared-block-end -->

## Wave 1: Mechanical checks

Run the consolidated script (one approval):

```
tools/audit/wave1.sh
```

It performs (and exits non-zero on any failure):

- `tox -eflake8` (the project's lint gate, also run by CI),
  over the python files the audited range changed, rather
  than the last commit of whatever is checked out, which is
  what the bare `tox -eflake8` CI gate lints. An empty
  default range has no files to give it, so it lints every
  tracked python file instead
- `tox -epy3` (the unit test suite via stestr)
- Mechanical style checks: no raw `print()` in non-test
  source (logging only), no bare `except:` clauses, no
  `except Exception:` without a re-raise or a logged
  message, advisory long-line check on the Python files
  the range changed, and an advisory check for trailing
  whitespace on touched lines

Exit codes:

| Code | Meaning                              |
|------|--------------------------------------|
| 0    | all wave 1 checks passed             |
| 1    | flake8 failed                        |
| 2    | py3 test suite failed                |
| 3    | raw `print()` added in non-test code |
| 4    | bare `except:` added in source       |
| 5    | could not reach the repository root  |
| 6    | the audit range is bad, could not be read, or holds no commits |

Codes 3 and 4 are the only fatal style checks, and both
inspect **only lines added** in the audited range, so
pre-existing intentional prints — the config and logging
bootstrap, the `kerbside` CLI — do not trip them. A
`print()` may still be added deliberately if its file
carries the marker comment `audit-allow-print`, and the
marker is read only from the files the check itself
inspects: a test file naming it, including this one's own
tests, grants no exemption, since a `print()` in a test
cannot trip the check and so can never need one. Every
other style check is advisory and does not change the exit
code.

If wave 1 fails, fix the cause and re-run before
spending on wave 2.

### Which commits are audited

Both scripts read `AUDIT_RANGE` from the environment, through
`tools/audit/audit-range.sh`. Unset, it is
`origin/develop...HEAD`. Set, it is one range or several
separated by whitespace, and every check covers all of them
and nothing that lies between them.

The default branch is whichever one `origin` has, read from
`refs/remotes/origin/HEAD`. A clone without that ref asks the
remote each time, so it needs the network. Run
`git remote set-head origin -a` once to record it.

To audit work that has landed, as a master plan's push-audit
phase does, give the script the plan's merges, in the order
they landed:

```
AUDIT_RANGE="$(tools/audit/audit-range.sh <merge-sha> [<merge-sha> ...])" || exit 1
export AUDIT_RANGE
```

Keep those as two lines: `export` on the first would hide a
failure. The script prints one range for each merge, and
refuses a commit that is not a merge, one that did not land
on `origin/develop`, and merges out of order. For commits
that landed without a merge, write `<first>^..<last>` by
hand.

**Do not replace the list with one span from the first merge
to the last.** It also holds every other change that landed
in between. One plan's audit read 991 added Python lines
against the 758 its merges landed, 233 of them another
change's tests, which three judgment agents then reviewed as
that plan's own work (#491).

Both scripts exit 6 before their first check if any range
names something that is not a commit here, has its ends
reversed, or changes nothing, or if the default branch
cannot be found. The message says what to write instead. A
landing that changed nothing is left out of the list, and
recorded as read and empty.

A default range that changes nothing means the branch has
nothing on it, or has already landed. Wave 1 still runs its
two tox gates, over the whole tree, and then exits 6, as no
commit was audited. Wave 2 has nothing to report and exits 6
at once.

File content is read from the last commit in the range, so
uncommitted changes are not audited, and both scripts warn
when there are some. The two tox gates are the exception:
they run on the files as they are checked out. When there are
several ranges, that last commit also holds whatever landed
between them. If wave 1 says that a marker exempted a
`print()`, check that the audited work added the marker.

The `git diff` commands in the briefs below take one range.
When there are several, run them once for each.

### Style conformance — judgment portion

The script covers what grep can prove. The remaining
style questions need a sub-agent to read code:

| Setting | Value  |
|---------|--------|
| Model   | sonnet |
| Effort  | low    |

**Brief for sub-agent (only if wave 1 passes):**

Check the diff, `git diff "${AUDIT_RANGE:-origin/develop...HEAD}"`
(the management session replaces this with the resolved
range), for adherence to project conventions in `AGENTS.md`:

- SPICE protocol handling: lives in the Rust proxy
  (`rust/kerbside-proxy/`), with packet grammar from
  the ryll `shakenfist-spice-protocol` crate; Python
  code must not reimplement SPICE parsing — the daemon
  talks to the proxy only through the gRPC contract in
  `kerbside/rpc/kerbside.proto`.
- Source backends: new sources subclass
  `kerbside.sources.base.BaseSource` and respect the
  documented method contract; capability flags are
  declared, not implied.
- API endpoints: pydantic request / response models;
  consistent auth decorator usage; audit events emitted
  for state-changing operations using the existing
  helper, not ad-hoc DB inserts.
- DB access: SQLAlchemy session lifecycle matches the
  existing per-request / per-task pattern; no raw SQL
  without justification; migrations are alembic-managed
  with both upgrade and downgrade paths.
- Config: new knobs go through `kerbside/config.py`
  pydantic models with sensible defaults and inline
  documentation, not via `os.environ` reads scattered
  through the codebase.
- Logging: messages use the project logger (no `print`,
  no bare `logging.info` against the root logger);
  log levels are appropriate (errors are errors, not
  warnings); user-controlled values are not logged in a
  way that enables log injection.
- Field rename / unit-change discipline: did any field
  silently change units (e.g. seconds → ms) without a
  rename or doc update?

Report a short list of any violations found. If none,
say "Style checks passed."

## Wave 2: Deeper review

Only run wave 2 after wave 1 passes.

Start with the consolidated mechanical script (one
approval):

```
tools/audit/wave2-mechanical.sh
```

It reports (does not block; never exits non-zero on
findings, only with wave 1's codes 5 and 6 when there is
nothing it can report on):

- TODO / FIXME / HACK / XXX in changed source files.
- Newly added `# noqa` annotations and what they
  suppress.
- Count of new test functions vs Python files changed.
- Documentation files touched (warns if none — the diff
  may have merited doc updates).
- New broad `except Exception` blocks (raw list —
  review whether each re-raises or logs appropriately).
- New `assert` statements in non-test code (asserts
  are stripped under `python -O`; usually a bug
  outside tests).
- Any new dependencies added to `pyproject.toml` /
  `bindep.txt` — surface for security review.
- New alembic revisions added — surface for migration
  review.

Then spawn the judgment agents below. They can run in
parallel.

### 2a. Code quality

| Setting | Value  |
|---------|--------|
| Model   | sonnet |
| Effort  | medium |

**Brief for sub-agent:**

The mechanical script
(`tools/audit/wave2-mechanical.sh`) already extracted
TODO/FIXME comments, broad excepts, asserts, and new
dependencies. Take that report as input.

Add the judgment-level review on the diff
(`git diff "${AUDIT_RANGE:-origin/develop...HEAD}"`; the
management session replaces this with the resolved range):

- **Duplicated code:** Are there significant blocks of
  duplicated logic that the mechanical scan can't see?
  Look for copy-paste patterns across hypervisor
  backends, packet parsers, or API endpoints.
- **Missed abstractions:** Should any new code be
  extracted into a shared module? Look for logic a
  second hypervisor backend or a second channel handler
  would likely need.
- **DB / connection lifecycle:** Are session scopes
  correct? Is there any path that opens a connection or
  acquires a lock without releasing it on the error
  path? Are SPICE channels closed cleanly on every exit
  path?
- **Triage the script's raw findings:** for each TODO /
  broad except / assert the mechanical script flagged,
  say blocking or advisory and why. Skip ones in test
  modules where they are appropriate.

<!-- shared-block: python-version-discipline v1 -->
Python version and typing (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/python-version-discipline.md`):

- No syntax or standard library API newer than the floor in
  `requires-python`. Structural pattern matching, `X | Y` unions in
  annotations evaluated at runtime, `tomllib`, and
  `datetime.UTC` each raise on an interpreter the package still
  claims to support, and none of them fail in CI when CI runs only
  the newest version. This is the finding to look for first: it is
  a real break on a real user's machine, not a style point.
- New and modified code carries type hints, and mypy is expected to
  be clean over it. A project part way through a staged rollout is
  held to the new code, not to the whole tree.
- Prefer the walrus operator and f-strings where they make the code
  read better, subject to the floor above.
- Raising the floor in `requires-python` is a supported-platforms
  decision, not a convenience: it drops users. If it is genuinely
  right, the platforms table, `requires-python` and
  `constraints.python` in `renovate.json` all move together.
<!-- shared-block-end -->

<!-- shared-block: comment-proportion v2 -->
Comment proportion (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/comment-proportion.md`):

- A comment or docstring earns its length by saying what the code
  cannot: the contract, the units, the failure modes, the reason a
  surprising choice is correct. Restating the code in prose is not
  documentation.
- A comment describes the code as it is now. What a block replaced,
  what was removed and which fix came when belong in the commit
  message, not the comment.
- The one exception is a previous mistake that must not be made
  again and that the implementation does not make obvious. It is
  written as the lesson ("do not X: Y happens"), not as the story
  of learning it.
- Measurements, figures, comparisons of alternatives and prose
  about user-visible behaviour go stale in a comment: they belong
  in `docs/`, the comment keeping the conclusion and a pointer.
- When the code a comment describes changes, rewrite the comment to
  fit. A paragraph appended to an existing comment is a finding.
- Treat as candidates any added comment or docstring that is longer
  than the code it documents, and any comment block over roughly
  fifteen lines attached to a body under ten. These are candidates,
  not verdicts -- a subtle algorithm, a public API contract, or a
  hard-won bug explanation can justify the length. In configuration
  (a workflow, an action, an Ansible task) the commented code is
  often one line, so the test is whether each sentence is still a
  constraint on that line.
- Where the length is not justified the finding is advisory, and
  the fix is to cut the restatement rather than delete the comment:
  keep the why, drop the line-by-line narration of the what.
- Where a repository's `source-size-ratchet` baselines comment
  blocks, it ratchets their length alone, so a block the length
  rule accepts can still fail the hook. That asks for a baseline
  entry with a reason in the pull request, not a shorter comment.
<!-- shared-block-end -->

<!-- shared-block: log-context v1 -->
Log context (shared block; do not edit -- the canonical copy
lives in shakenfist/development at
`templates/shared-blocks/log-context.md`):

- A warning or error about a request, connection or object says
  which one it was, and who asked, using what is in scope at that
  point. "Token is invalid, denying connection" with no client
  address is a finding: nobody can act on it.
- Attach the context once, where the request arrives, and log
  through that logger from then on, adding to it as more becomes
  known. Fields repeated at each call are the ones a new call
  forgets.
- Use the logger's structured fields rather than message text
  where it has them, and the names other components already use
  for the same thing, so that one query follows a request across
  all of them.
- Choose fields by name. Never log a whole request or object: it
  may carry a token, ticket or password.
- A message with no requester or object behind it, such as one
  about startup or configuration, needs none of this.
<!-- shared-block-end -->

<!-- shared-block: embedded-languages v1 -->
Embedded languages (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/embedded-languages.md`):

- A program in one language does not live inside a file of another:
  no Python in a shell heredoc or a `python3 -c` string, no shell
  script in a Python string. Linters, type checkers and reviewers
  read a file as the language its name says, so nothing checks the
  embedded program, and the container's quoting rules become traps
  inside it.
- The fix is to do the job in the container's own language, or to
  move the program to a file of its own that takes arguments. Length
  is not a defence: a short program is a short file.
- These are not findings:
  - Shell in a workflow `run:` step, a Makefile recipe or a
    Dockerfile, where the format requires it. More than about five
    lines is a candidate to move into a script, not a finding that
    needs a marker.
  - A short filter in awk, sed or jq, a regular expression or a
    database query: languages made to be written inside another.
  - Inline assembly through a language's own facility for it.
  - Text that is data where it sits: a fixture fed to the tool under
    test, or a template for a file being generated. A program the
    container writes out only in order to run it is not data.
- Anything else needs an exception at the site, in a comment reading
  `audit-ok: embedded-languages -- <reason>`. The reason says why a
  separate file cannot work, such as a script that must reach a host
  as one self-contained file. An embedded program with no marker, or
  a marker whose reason is only brevity or convenience, is a finding.
<!-- shared-block-end -->

!!! note "In this project"
    The tree predates this block and already holds embedded
    programs: Python in shell heredocs under `tools/` (`sf-e2e`,
    `ovirt-e2e`, `proxmox-e2e`, `kolla-e2e`, `direct-qemu`, `demo`,
    `wave0-scan.sh`) and `python3 -c` strings in `tools/` and
    `demo/` (`gitleaks-scan.sh`, `ci/check-required-checks.sh`,
    `get-console.sh`, `entrypoint.sh`). Those are backlog, not
    findings against whichever branch next touches the file. A site
    the diff adds, or an embedded program the diff changes, needs
    the `audit-ok` marker or a move into a file of its own.

<!-- shared-block: source-file-size v3 -->
Source file size (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/source-file-size.md`):

- Where a repository tracks whole-file human review, a file's cost
  is its length times how often it is touched: every change
  discards the review of the whole file, and the next session
  re-reads all of it. That, rather than taste, is why length is
  worth raising in review at all.
- Treat a source file over roughly 800 lines as a candidate to
  split, and one over roughly 1,500 as wanting a stated reason to
  stay whole. These hold whether or not a repository tracks review
  per file: tracking is what makes the cost repeat and become
  measurable, not what makes a long file expensive to read.
- There is no cap, and no file is ever forced to split: a file
  already over 1,500 lines may stay exactly that long. What it may
  not do is grow more than 5% past its baseline entry, and no file
  may cross 1,500, without a reviewed edit to the repository's
  baseline of oversize files -- the ratchet in
  shakenfist/development's `templates/source-size-ratchet/`
  checks that on every commit.
  Raising an entry is allowed: it is the stated reason, asked for
  where a reviewer cannot scroll past it. Where a repository has
  not adopted the ratchet, the push auditor applies the same rule
  by hand.
- The push auditor reads the files the diff touches, not only the
  diff. A branch that grows a file already over 800 lines is a
  finding to raise even when its own addition is small, because
  per-diff review is how slow growth gets past: every step looks
  reasonable on its own. Under 1,500 the finding opens a question
  rather than recording a defect. A raised baseline entry is
  reviewed as the decision it is, and its reason belongs in the
  pull request description.
- Generated files, vendored trees and protocol or data tables are
  exempt: they are not read the way source is, and a tool that
  counts them -- the ratchet included -- is measuring the wrong
  thing, so they belong in its exclusion list, not its baseline.
- Split along a seam that already exists -- one module's public
  entry point, one check, one subcommand, one endpoint -- so that
  a later change touches one of the pieces rather than all of
  them. A file split at a line number rather than at a seam is
  worse than the long file it replaced.
- Length is never reduced by deleting the comments and docstrings
  that explain why the code is the way it is. Those are what make
  a long file reviewable, and trading them for a line count makes
  the review worse while making the number better. A diff that
  shrinks a baselined file by deleting rationale comments or
  docstrings is a finding, not a win: the ratchet counts lines and
  cannot tell the difference, so the reviewer has to. Cut
  duplicated scaffolding first; see `comment-proportion` for what
  earns its length.
<!-- shared-block-end -->

!!! note "In this project"
    Kerbside has adopted the ratchet. `tools/source-size-ratchet.py`
    checks every tracked source file against
    `tools/source-size-baseline`, from the `source-size-ratchet`
    pre-commit hook and from the `source_size_ratchet` job in
    `functional-tests.yml`, so the auditor reads the baseline diff
    rather than applying the 1,500-line rule by hand: a raised or
    added entry *is* the stated reason, and it is reviewed as the
    decision it is, with the reason in the pull request description.
    An entry the branch did not need is as much a finding as a
    missing one. The length baseline carries 5% headroom, so growth
    inside it leaves no baseline diff: the ratchet names such files
    on every run, and the auditor still reads the lengths of the
    files the diff touches. The comment-block baseline has none.

    Comment blocks over fifteen lines are ratcheted the
    same way against `tools/comment-block-baseline`, so a raised or
    added entry there wants its reason in the description too.

    Two things the ratchet does not do for you. It does not enforce
    the 800-line threshold at all, so a touched file growing past
    roughly 800 lines is still a question to raise by hand. And it
    counts only the extensions in its `SOURCE_EXTENSIONS` -- Python,
    Rust, C/C++, Go, shell, JavaScript/TypeScript and CSS -- so
    growth in YAML, Jinja templates, HTML or `.pyi` stubs is
    invisible to it and is the auditor's to catch; the largest
    hand-written non-test file in the tree,
    `.github/workflows/functional-tests.yml`, is one of those. See
    "Source file size" in
    [`docs/development.md`](docs/development.md).

<!-- shared-block: plan-references-in-code v2 -->
Plan references in code (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/plan-references-in-code.md`):

- Code, comments, docstrings, test names, fixture descriptions and
  configuration describe the software as it is now. Which plan,
  phase, step or decision produced a line is history, and the plan
  and the commit log already keep it. Do not write "added in phase
  5", "per decision 3", "pending step 5f" or "the phase-4 leaks
  pass": a reader of the code has not read the plan, and the
  number tells them nothing.
- A bare plan label is the same defect as the spelled-out citation:
  `D13`, `P7` (where a phase plan renumbers its decisions to avoid
  colliding with its master plan's), `F5` and `N1` (a survey's
  findings and its census). The citing file usually does not name its
  plan on the same line, so the pointer does not resolve even with
  every plan still in the tree. Retirement erases the referent
  silently: plan retirement rewrites `PLAN-*.md` pointers because
  they are machine-visible, but nothing machine-visible points at a
  bare `D5`.
- Where a comment cites a plan to explain why the code is the way
  it is, the explanation belongs in the comment. Write the reason
  -- the constraint, the measurement, the failure it prevents --
  and drop the citation. A pointer standing in for the reasoning
  costs every reader a detour, and rots when the plan is archived
  or renumbered.
- A plan link is acceptable only for work that is not built yet: a
  deliberate gap or refusal whose lifting is planned, where
  "deferred; see `PLAN-foo.md`" tells the reader the gap is known.
  The link comes out when the work lands. Prefer an issue link
  where one exists, and write a plan in another repository as an
  absolute URL; the `plan-source-references` audit checks that
  these links resolve.
- Plan documents and commit messages may cite phases and decisions
  freely; recording that history is their job.
- "Phase" in its ordinary sense -- a two-phase commit, a compiler's
  link phase -- is not a plan reference.
- A plan reference a diff adds to code is a finding to fix before
  pushing. References on lines the diff does not touch are backlog,
  not findings against the change.
<!-- shared-block-end -->

Report findings as a bullet list. For each finding,
state the file, line, and whether it's blocking (must
fix before push) or advisory (can address later).

### 2b. Test review

| Setting | Value  |
|---------|--------|
| Model   | sonnet |
| Effort  | medium |

**Brief for sub-agent:**

Review the diff, `git diff "${AUDIT_RANGE:-origin/develop...HEAD}"`
(the management session replaces this with the resolved
range), for test coverage:

- Does every new public function, endpoint, or SPICE
  packet path have test coverage?
- Do the tests include adversarial cases (malformed
  SPICE messages, oversized lengths, malformed JSON,
  missing fields, expired tokens, wrong tickets)?
- Are there any assertions that test implementation
  details rather than behaviour (fragile tests)?
- Are there any new modules, endpoints, or hypervisor
  backends with zero test coverage that should have at
  least basic tests?
- If the diff touches the tempest plugin or
  `loadtests/`, do the integration tests still assert
  the user-visible behaviour, not just that the call
  didn't error?

Also verify:
- All existing tests still pass (wave 1 already
  confirmed this, so just check the wave 1 result).
- Note whether the tempest plugin in
  `tempest-plugin/kerbside_tempest_plugin/` should be
  re-run end-to-end to verify integration behaviour for
  this diff.

<!-- shared-block: functional-test-coverage v1 -->
Functional test coverage (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/functional-test-coverage.md`):

- The standard is "do we run the code to do the real thing, and
  does it work as intended". Every subcommand exposed on the command
  line, and every endpoint exposed by an API, should have a test
  that exercises it for real rather than against a mock of itself.
- For a change that adds or alters user-visible behaviour, the
  question to answer is which functional test would have failed
  before it and passes after. If there is none, that is the finding,
  and it is a finding about this change rather than a note for
  later.
- Unit tests are held to no coverage percentage, but a branch that
  is reachable from outside the process and has no test is worth
  naming. Error paths and argument validation are where this bites:
  they are the code most often written once and never run again.
- Mocking the system under test proves nothing. Mock the boundary --
  the network, the clock, the hypervisor -- and let the code being
  tested actually run.
- Where a gap is real but out of scope for the change in hand, say
  so plainly and record it, rather than silently widening the
  change or silently leaving it unsaid.
<!-- shared-block-end -->

<!-- shared-block: test-tooling-separation v1 -->
Test and tooling separation (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/test-tooling-separation.md`):

- For each test the change adds or moves, ask what it guards: does
  an operator or user run it, or does only this repository? Tests of
  our own scripts, CI workflows, functional suite helpers, lint
  configuration and documentation checks are of the second kind.
- In a Python package those live in a `tools/` directory beneath the
  package's `tests/`, so that a reader can tell which tests cover
  production code. One among the product tests is a finding.
- What a test guards decides it, not what it imports. A tooling test
  may import product code, and the `test-tooling-separation` audit
  cannot see that it is misplaced, so look for that case.
- Shipped templates, example configuration and deployment roles are
  product. So is a test holding product code and its documentation
  together.
- No product test imports from the tooling tests. A helper both need
  sits above the two.
- This does not apply to a repository whose product is its tooling,
  or to tests which sit outside a Python package.
<!-- shared-block-end -->

!!! note "In this project"
    The two halves are `kerbside/tests/unit/tools/` (tooling tests)
    and `kerbside/tests/unit/kerbside/` (product tests), one level
    deeper than the block's wording; see "Running the test suite" in
    [`docs/testing.md`](docs/testing.md). The tempest plugin's tests
    under `tempest-plugin/kerbside_tempest_plugin/tests/` are product
    tests of a separate releasable.

<!-- shared-block: evidence-controls v1 -->
Evidence discipline (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/evidence-controls.md`). This applies both to
the change under review and to the findings you report about it:

- A negative result asserted without a positive control is a
  finding. "Not found" and "the query never ran" are
  indistinguishable from the result alone, so a change that reports
  nothing found must also show something being found through the
  same code path. For a pattern-based check, show the pattern
  matching a line you know is present; a judgment review satisfies
  this by naming the files it read.
- A claim says what was compared, not what kind of check was run.
  "Matches HEAD plus the one staged file" is the claim; "verified
  against HEAD" implies more than was done, and the gap between the
  two is where overclaiming lives.
- Where a document asserts a count drawn from a file, the
  reconciliation is an explicit step and the command that did it is
  recorded. A figure and its evidence in separate files drift
  silently, and a reader cannot repeat a check nobody wrote down.
- A checksum proves the bytes are the ones stored. It cannot prove
  the right bytes were stored, so treat integrity and correctness
  as separate questions with separate evidence.
- Coordinating with other agents or sessions follows `docs/swarm.md`
  in shakenfist/development.
<!-- shared-block-end -->

Report findings as a bullet list grouped by file.

### 2c. Documentation review

| Setting | Value  |
|---------|--------|
| Model   | sonnet |
| Effort  | medium |

**Brief for sub-agent:**

Check that documentation matches the current code
state. Read the diff,
`git diff "${AUDIT_RANGE:-origin/develop...HEAD}"` (the
management session replaces this with the resolved range),
and verify:

<!-- shared-block: readme-discipline v2 -->
README discipline (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/readme-discipline.md`):

- New user-visible features are documented in `docs/` (and
  `ARCHITECTURE.md` / `AGENTS.md` where appropriate), not by
  adding bullets to `README.md`.
- `README.md` is a pitch: what the project is, who it is for,
  minimal installation instructions, a small number of usage
  examples, and curated absolute links into `docs/`. It only
  changes when the pitch, the install story, or the
  documentation links change.
- README growth is itself a finding: if the diff adds README
  content that belongs in `docs/`, flag it as blocking and
  move it.
- A short section near the end that says where to arrange
  paid support, commercial development or sponsorship is part
  of the pitch, not growth. Keep it to a few lines and link to
  the page that holds the details, rather than copying them.
<!-- shared-block-end -->

<!-- shared-block: llm-doc-discipline v1 -->
AGENTS.md and ARCHITECTURE.md discipline (shared block; do not
edit -- the canonical copy lives in shakenfist/development at
`templates/shared-blocks/llm-doc-discipline.md`):

- `AGENTS.md` is a working guide: the conventions, invariants and
  gotchas an agent cannot infer by reading the code, plus curated
  links into `docs/`. It is loaded into every session, so every
  line costs context on every task.
- `ARCHITECTURE.md` is a map: the component inventory, how data
  moves between components, and why the shape is the way it is.
  A deep dive on one subsystem belongs in `docs/`, where humans
  benefit from it too.
- One canonical home per fact. If `docs/` covers it, link to it
  instead of restating it -- and the same rule applies between
  `AGENTS.md` and `ARCHITECTURE.md`.
- Neither file is a reference manual, a runbook, or a changelog.
  CLI flags, configuration keys, wire protocols, step-by-step
  procedures and plan history go to `docs/`.
- Growth in either file is itself a finding: if the diff adds
  content that belongs in `docs/`, flag it as blocking and move
  it.
<!-- shared-block-end -->

- `ARCHITECTURE.md` reflects any change to the shape of
  the system: new or modified proxy components,
  hypervisor backends, channel types, or the connection
  lifecycle.
- `AGENTS.md` reflects any change to a convention — a
  new invariant or gotcha an agent cannot infer from
  the code. New dependencies and build commands are
  documented in `docs/development.md` instead.
- Protocol documentation in `docs/` is consistent with
  the implementation. In particular: if a packet type,
  capability, or channel was touched, the matching page
  under `docs/spice/` has been reviewed.
- Plan files in `docs/plans/` are up to date —
  completed phases are marked complete, deferred items
  are listed.

<!-- shared-block: reading-guide-discipline v1 -->
Reading guide discipline (shared block; do not edit -- the
canonical copy lives in shakenfist/development at
`templates/shared-blocks/reading-guide-discipline.md`):

- Where the project carries a reading guide,
  `docs/reading-guide.md` is an order to read its code in and
  what to look at in each file: the invariants a file keeps,
  where a mistake would be subtle, and what to read beside it.
  The top-level `README.md` links it, so somebody who was never
  told finds it anyway. The `reading-guide` consistency
  criterion decides which projects need one; this is what review
  asks of it once it is there.
- A diff that adds, moves, splits or renames a file the guide
  names leaves the guide wrong, and a guide describing code that
  is not there is worse than none. Fixing it belongs in the same
  branch; leaving it is a finding.
- The guide names code by symbol rather than by line number, and
  states the conventions that hold everywhere once, at the
  front, rather than a file at a time.
- **If the guide has to explain something that makes no sense,
  the finding is in the code and not in the guide.** A seam that
  has to be apologised for, a flow the reader is walked around
  rather than through, a file whose contents can only be
  explained by how it came to be: write the explanation down,
  and then raise the refactor it is asking for. A reading guide
  is the cheapest structural review a project gets -- nothing
  else makes somebody state, in order and in prose, what each
  part of the system is for -- and a design that cannot survive
  being stated that way has already told you something.
- That refactor is a finding, not a blocker on the branch under
  review. Say how large it looks and where it should land --
  here, or as a plan of its own -- and leave the decision with
  the operator.
<!-- shared-block-end -->

!!! note "In this project"
    Kerbside carries no `docs/reading-guide.md` and `README.md` links
    none, so this block applies only once one lands; its absence is
    not a finding while the reading-guide consistency criterion does
    not select this repository.

<!-- shared-block: diagram-discipline v1 -->
Diagram discipline (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/diagram-discipline.md`):

- A diagram of *structure or flow* -- components and the arrows
  between them, an ordered exchange of messages, a state machine
  -- is written as a fenced `mermaid` block, not drawn in ASCII.
  GitHub renders those natively and the mkdocs sites render them
  through `pymdownx.superfences`, so the same source is a picture
  in both places.
- Not every box of characters is a diagram. These stay as plain
  code fences, because mermaid cannot express them and would lose
  what they show: directory and file trees; memory maps, address
  space layouts and register or bit-field diagrams, where column
  alignment carries the meaning; wire-format and on-disk byte
  layouts; captured terminal output; and tables. The test is
  whether the picture is nodes and edges. Something that is a
  table with lines drawn on it is a table.
- Pick the diagram type that matches the claim: `flowchart` for
  components and data flow, `sequenceDiagram` for an ordered
  exchange between parties, `stateDiagram-v2` for a state
  machine, `erDiagram` for data relationships. A sequence drawn
  as a flowchart has thrown away the ordering it existed to show.
- A new ASCII box-and-arrow diagram in the diff is a finding.
  Converting one the diff already touches is in scope; converting
  every other diagram in the file is not, because a sweep is its
  own change and its own review.
<!-- shared-block-end -->

<!-- shared-block: plan-phase-references v1 -->
Plan phase references (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/plan-phase-references.md`):

- Documentation outside plans directories describes the current
  state of the software, not the history of how it was built. Do
  not write "implemented in phase 5" or "since phase 3 of the
  two-tier CI plan": a reader wants to know whether a feature
  exists, not which phase of which plan delivered it.
- If a documented behaviour is implemented, describe it plainly.
  If it is planned but not yet implemented, link to the master
  plan in `docs/plans/` instead of citing a phase number.
- Reserve the word "phase" for plan documents. A procedural
  document describing a live multi-stage process (a release
  runbook, say) should call its stages "steps" or "stages", so
  that a phase reference in `docs/` is always a plan smell.
- The consistency audit greps `README.md` and `docs/` (excluding
  plans directories) for "phase <number>". Append
  `<!-- audit-ok: phase-reference -->` to a line only when the
  reference is genuinely not about an implementation plan.
<!-- shared-block-end -->
- If the changes affect the hypervisor-facing contract,
  note whether `shakenfist/kerbside-patches` needs a
  matching update.
- If client behaviour changed in a way Ryll cares
  about, note whether `shakenfist/ryll/docs/` needs a
  matching update.

Report findings as a bullet list. "No documentation
gaps found" is a valid answer.

### 2d. Security review

| Setting | Value |
|---------|-------|
| Model   | opus  |
| Effort  | high  |

**Brief for sub-agent:**

Security review of the diff
(`git diff "${AUDIT_RANGE:-origin/develop...HEAD}"`; the
management session replaces this with the resolved range).
This requires careful judgment — read the actual code,
not just the diff summary.

Kerbside sits between untrusted SPICE clients and
trusted backend hypervisors, holds short-lived tickets,
proxies binary protocol traffic, exposes a REST API, and
maintains an audit log. The following classes matter:

- **Input validation:** Could malformed SPICE messages
  cause unhandled exceptions, unbounded memory
  allocation, or pass-through of attacker-controlled
  lengths to the backend? Look for unchecked
  `struct.unpack` results, unbounded `read()` calls,
  and integer fields used as allocation sizes or
  offsets without bounds checking.
- **Authentication and authorisation:** Are API
  endpoints correctly gated by the documented
  decorator? Are SPICE-level tickets validated against
  the expected source / VM / user? Is there any
  endpoint that should require auth but doesn't?
- **Token / ticket lifecycle:** Are tickets and tokens
  generated with sufficient entropy
  (`secrets`, not `random`)? Are they single-use where
  the design says so? Are they invalidated on session
  end? Are they ever logged?
- **Credential handling:** Are passwords, tickets,
  CA private keys, and connection strings handled
  safely? Are any logged at info / debug level? Are
  they ever returned in API responses?
- **TLS safety:** Is certificate validation correct on
  both client-facing and backend-facing connections?
  Are there paths where TLS could be silently
  downgraded? Is CA bundle handling sound?
- **SQL safety:** Are all queries parameterised through
  SQLAlchemy? Any raw SQL or `.format()`-built queries?
- **SSRF / file access:** Does any new code fetch URLs
  or open file paths derived from user input without
  validation?
- **Audit log integrity:** Are all state-changing
  operations audited? Is the audit event taxonomy
  consistent? Could a caller suppress or forge an
  audit event?
- **Resource exhaustion:** Could a malicious client
  cause unbounded memory growth, file descriptor
  leaks, connection-pool exhaustion, or CPU spin? Is
  there a per-connection or per-token limit?
- **Migrations:** Do alembic revisions destroy data
  that might be needed for rollback? Is the downgrade
  path safe?

<!-- shared-block: path-traversal-review v1 -->
Path construction from outside data (shared block; do not edit --
the canonical copy lives in shakenfist/development at
`templates/shared-blocks/path-traversal-review.md`):

- Treat as a candidate any filesystem path built from a value the
  process did not choose: a request parameter, an image name, tag or
  digest, a layer path, an archive member name, a filename out of a
  configuration file or a database row.
- The question is not whether the value looks dangerous but whether
  the resulting path is *proved* to stay inside its intended base
  directory. Resolve the joined path with `os.path.realpath()` and
  verify it still starts with the base; a check on the untrusted
  component alone is defeated by symlinks and by encodings the
  check did not anticipate.
- Prefer a helper that cannot be forgotten at a call site --
  `safe_path_join()` in occystrap, or the framework's own
  (`send_from_directory` in Flask) -- over an inline guard repeated
  at each join.
- Archive extraction is the case most often missed: a member name
  inside a tarball or zip is attacker-controlled in exactly the same
  way as a request parameter.
- Where a bare join is correct because every component is
  process-chosen, say so in a comment rather than leaving the
  reader to re-derive it.
<!-- shared-block-end -->

Report findings with severity (critical / high /
medium / low / informational). For each finding,
state the file, line, the vulnerability class, and a
recommended fix.

## Management session checklist

After all agents complete, the management session
should:

- [ ] Wave 1 passed (flake8, tests, style grep).
- [ ] Wave 2 findings reviewed.
- [ ] Any blocking findings from 2a/2b/2c have been
      fixed and re-verified.
- [ ] Any security findings from 2d have been
      assessed — critical and high must be fixed before
      push.
- [ ] The commit history is clean (no fixup commits
      that should be squashed, no accidental files,
      no committed `kerbside/_version.py` or other
      build artefacts).
- [ ] The branch is up to date with the target branch
      (rebase if needed).
- [ ] Ready to push.
