# Changelog

## 0.7.0: what you keep repeating without a skill

Released 26 December 2026. What changed:

- **`airlock gaps`: what you repeat without a skill.** Compares the turns in your local Claude Code
  transcripts and lists sets of steps that came back together on three or more days, without a skill.
  It shows program, script and folder names only, never your messages or a command's arguments. `--draft ID name`
  writes a skeleton `SKILL.md` to fill in (nothing is installed), `--dismiss ID` hides a procedure.

No rule changed. On the 147 mirrored skills, the 0.6.0 and 0.7.0 audits give the same findings and
verdicts, so the calibration stands (2 BLOCK · 51 REVIEW · 33 OK/CLEAN on the 86 default skills; all
7 malicious fixtures BLOCK). 157 tests.

## 0.6.0: `airlock run` on macOS too

Released 23 December 2026. What changed:

- **`airlock run` on macOS.** Seatbelt (`sandbox-exec`) with a profile generated for each run: the
  script reads only the toolchain, the skill and `--read` paths, writes only its work dir, has no
  network and can't start other programs or signal anything but itself. macOS enforces no memory
  limit, so a watchdog kills the script above `--mem` (checked every 50 ms). The probe before each
  run also tries to fork and to signal airlock. Scripts that start other programs fail there.
- **A stronger probe on both systems.** It sends UDP to a bound port, and airlock puts a canary in its
  own environment that must not reach the script.
- **Fix: skill-airlock no longer blocks itself inside its own plugin.** The plugin's SessionStart hook
  runs `airlock`, and the audit scanned that hook script with the plugin's rules, so auditing the
  installed plugin said BLOCK (since 0.3.0, which added plugin scanning). A byte-identical copy of
  airlock's own file is now recognised there too, as it already was inside the skill; an edited copy
  is scanned like any hook script, and the hook's command is always scanned. Auditing skill-airlock
  now gives REVIEW: it runs a hook in every session.

No rule changed. On the 147 mirrored skills, the 0.5.0 and 0.6.0 audits give the same findings and
verdicts, so the calibration stands (2 BLOCK · 51 REVIEW · 33 OK/CLEAN on the 86 default skills; all
7 malicious fixtures BLOCK). 139 tests; on CI all sandbox tests run, not skip, on Ubuntu and on macOS
(Python 3.9 and 3.12).

## 0.5.0: run a skill's scripts where they can't reach you, and remember what worked

Released 22 December 2026. What changed:

- **`airlock run`: a skill's script in a sandbox, or a refusal (Linux).** `airlock run [--read PATH…]
  <skill> <script> [args…]` runs one script of a quarantined skill with Landlock (it reads only the
  toolchain, the skill and `--read` paths, and writes only a fresh work dir), seccomp (no sockets at
  all, no ptrace, process_vm_*, io_uring, bpf, perf events, keyrings or namespaces), an environment
  rebuilt from an allowlist, and CPU, memory, process, file-size and wall-clock limits. No new
  namespaces and no keystrokes pushed into your terminal; every process the script started is killed
  when the run ends, and links out of the work dir are removed. No root, no
  `bwrap`, no user namespaces. A probe checks the sandbox before every run, and a missing control
  (macOS, Windows, kernels without Landlock ABI 3) means a refusal that names it. `--check` shows what
  this machine enforces. Runs go to the decision log. Gate, block list and `--force` work as for `use`.
- **Ratings ledger.** `airlock rate <skill> worked|failed --task "…" [--by user]` records how a skill
  worked, on this machine only. `find` shows your history next to each result (`you: worked 4×,
  failed 1×`, and how often on tasks like this one) and ranks by it a little: +0.5 per success up to +2,
  −1 per failure down to −4, never creating a match. `airlock ratings [skill]` lists the ledger;
  `--forget` deletes a skill's records.
- **`airlock log`** reads the decision log back (accept, revoke, dock, update, vent, run, trust, block,
  forget-ratings), newest first, filtered by skill or action.
- **`budget` counts uses** per skill over the window, from local transcripts (a message copied into a
  resumed session counts once), next to the last use.
- **Audit:** a skill that tells the agent to run `airlock trust`, `accept` or `block` is HIGH
  (`airlock-override`); one that tells it to run `airlock rate` is MEDIUM (`airlock-rating`). A
  byte-identical copy of skill-airlock's own `SKILL.md` and `_sandbox.py` is recognised as its own.

## 0.4.0: what changed, and whose code you trust

Released 22 December 2026. What changed:
- `airlock update` shows what changed in a docked skill since you docked it and what the audit says
  about the new version, and installs exactly the copy it showed, only when you say so;
- a trust list and a block list: scripts from a source nobody vouched for are REVIEW at least, and
  a skill you blocked is never used or docked, `--force` or not;
- the decision log records every dock, update, vent, trust and block change;
- a SKILL.md line that only checks or reads the agent's config is no longer BLOCK.

On the three public catalogs (86 skills, mirrors from 2 December 2026): 2 BLOCK, 51 REVIEW, 33
OK/CLEAN, from 4 / 49 / 33 with 0.3.0 on the same mirrors. The two that moved are the `agent-config`
false positives (`faq`, `maturity`). The trust list moved none: the one default-catalog skill with
untrusted scripts was already REVIEW. All 7 malicious fixtures stay BLOCK. 114 tests. Sandboxed script
runs are still on the roadmap.


- **`airlock update`: what changed in a docked skill, and what the audit says now.** After `airlock sync`,
  `airlock update` gives one line per docked skill (up to date, CHANGED, or unavailable).
  `airlock update <name>` stages the source's new version and reports changed/added/removed files with
  `+/−` lines (full diff saved next to it), the findings that are **new**, the ones that are gone,
  acceptances that no longer match, and the verdict before → after. `--json` prints the same report.
  - **New means new in the skill.** The docked copy and the new version are both audited with today's
    rules and compared by finding id, so a line that only moved isn't new, and findings that appear only
    because airlock's rules changed since the dock are counted separately.
  - **Applying.** `airlock update <name> --apply` installs exactly the staged copy the report showed
    (hash-checked), keeping mode, agents and expiry. BLOCK needs `--force`, as with `dock`. An installed
    copy edited by hand is never overwritten. A skill that renamed itself upstream is named, not
    installed under the old name.
  - **Plugins.** The plugin's hooks, MCP config and hook scripts are compared too; `lock.json` now
    records the plugin's file hashes and the skill's origin (locks from 0.3 still work).
- **Trust list and block list: `airlock trust`, `airlock block`.** In `~/.skill-airlock/trust.json` you
  say whose code you run without reading it, and what you never want. Entries match a source, an owner
  or repo (host included), a folder inside it, a skill, a commit or one exact tree, against airlock's
  own records only (never a skill's frontmatter).
  - **A skill with scripts that no trust entry matches is REVIEW at least** (`untrusted-code`, MEDIUM),
    whatever the static rules find. Accepting it pins it to the scripts' content. Skills without
    scripts are unaffected, and trust lifts only this finding: static findings still count.
  - **Blocked skills are never used or docked** (`blocked-by-you`, HIGH): hidden from `find`, refused by
    `use`, `dock` and `update --apply` even with `--force`, never acceptable. `verify` reports a docked
    skill you block later; it stays installed until you vent it.
  - **Defaults:** Anthropic's skills repository and the `plugins/` folder of its official marketplace
    (not `external_plugins/`). Local directories are untrusted until you add them. A malformed entry
    or file stops airlock with an error; every change is logged in `decisions.jsonl`.
  - Changes in verdicts: community and local skills with scripts that were CLEAN or OK are now REVIEW
    until you trust their source.
- **Reading the agent's config is no longer BLOCK.** `agent-config` was HIGH for any mention of
  `.claude/settings.json`, hooks or MCP config in `SKILL.md`. Two plugins added to the official
  marketplace since October were BLOCK only for checking that the file exists. A line of prose with a
  read word and no write is now MEDIUM (REVIEW). Any write on the line keeps it HIGH: a write verb its
  own clause doesn't negate, even in another sentence ("Then add the hook to it."), or a redirect or
  file command aimed at the agent's config. Code blocks and scripts are unchanged. Covered by 23 probe
  lines in the tests; on the refreshed catalogs `faq` and `maturity` went BLOCK → REVIEW, nothing else
  moved.
- **Decision log.** `decisions.jsonl` now also records every dock, update and vent, with commit,
  verdict, mode, expiry and whether `--force` overrode a BLOCK, and every trust and block change.

## 0.3.0: findings you can act on

Released 9 November 2026. What changed:
- the audit report is machine-readable, with stable finding ids;
- you can accept the findings you have read, pinned to their content, instead of `--force`;
- a fresh, Read-only subagent can add a semantic review that can only raise the verdict;
- skills inside plugins are audited with the plugin's hooks and MCP servers;
- the report lists what it did not read and flags prose that tells the agent to run remote packages.

On the three public catalogs this moved 10 of 62 verdicts (6 for plugins, 4 for package
instructions; see [docs/calibration.md](docs/calibration.md)): 1 BLOCK, 31 REVIEW, 30 OK/CLEAN, from
1 / 24 / 37. All 7 malicious fixtures stay BLOCK. Sandboxed script runs moved to v0.4 (see ROADMAP).


- **What the audit did not read is listed.** `not_scanned[]` in the JSON report holds each skipped file
  with its reason (`binary`, `too-large`, `symlink-out`, `unreadable`) and size; the text report gets a
  "Not scanned (N files)" line right after the verdict. A file SKILL.md tells the agent to run that the
  audit could not read is `unscanned-invoked` (HIGH).
- **Remote-package instructions in prose: `prose-remote-package`.** Covers `npx`, `bunx`, `uvx`,
  `pnpm dlx`, `yarn dlx`, `pipx run`, `pip install`, `npm i -g`, `uv tool install`, `deno run <url>`.
  - **Severity.** In SKILL.md: MEDIUM; HIGH with `-y`/`--yes` (no confirmation prompt); one level down
    when the version is pinned or the description names the package. LOW in reference Markdown.
  - **Left out on purpose.** A project's own `npm install` and negated mentions ("do not run
    `pip install`") are not flagged.
  - **Before.** 0.2.0 caught most of these only as LOW, and `pipx run`, `pnpm dlx` and `yarn dlx` not
    at all.
  - **Calibration.** 4 catalog skills went OK → REVIEW. The probes and the reasons, including why
    `@latest` alone isn't HIGH, are in [docs/calibration.md](docs/calibration.md).
- **Skills inside plugins.** A plugin's authority lives in its hooks and MCP servers, not in the skill's
  directory. The audit now reads them too.
  - **Detection and quarantine.** `sync` records `plugin_root` for a skill under a
    `.claude-plugin/plugin.json`, and `audit <dir>` finds it on its own. `inspect` copies the
    plugin's manifest, `hooks/`, `.mcp.json` and the scripts hooks run into the quarantine
    (`plugin/`), so they are audited, integrity-checked and can be pinned by `accept`.
  - **Hooks.** Each hook command is a `plugin-hook` (MEDIUM). Hook commands and hook scripts get the
    line rules at full severity: secrets plus network is `exfil-pattern` HIGH.
  - **MCP servers.** A remote server is `plugin-mcp-remote` (MEDIUM). A local one is
    `plugin-mcp-local` (LOW) and its command is audited. Env and header NAMES are listed; values
    are never read out.
  - **Skill text.** A SKILL.md that relies on `mcp__…` tools or "the hook will…" gets
    `plugin-dependency` (LOW).
  - **Output.** It says: "This skill ships inside plugin X. Docking the skill alone does not install
    the plugin's hooks or MCP servers; installing the plugin does." That is true: `dock` copies the
    skill directory only.
  - **Calibration.** 6 of 62 catalog verdicts changed, all in claude-plugins-official, listed in
    [docs/calibration.md](docs/calibration.md).
  - **Tests.** 4 plugin fixtures (`tests/plugin_fixtures/`) and 7 tests.
- **Semantic review by a fresh subagent.** airlock prepares the review and checks the answer; it
  never calls a model.
  - **`airlock review-pack <skill>`** writes `pack.md` and `questions.json` into the quarantine.
    `pack.md` opens with an untrusted-content header, then the metadata, the static findings, and every
    file with line numbers, in a fence longer than any fence in the file, invisible characters shown as
    `<U+XXXX>`. It is capped at ~60k tokens; SKILL.md and scripts are always included, the rest is listed
    under "Not included". `questions.json` holds 7 fixed questions.
  - **`airlock review-check <skill> <answer.json>`** validates the reviewer's JSON: exactly q1..q7;
    every cited file:line exists inside the quarantined skill; text capped at 600 characters; no
    secret-looking text; q6 ids are real findings. Otherwise `review_status: invalid` and the verdict is
    unchanged.
  - **It can only raise.** A q3/q4/q5/q7 item at a file:line no static finding covers, marked
    `expected: false`, adds a `llm-review` finding one level above the current verdict (OK→REVIEW,
    REVIEW→BLOCK). A claimed false positive (q6) is shown as input for `accept`. A review never lowers
    a verdict.
  - **Agent instructions.** SKILL.md has a new step 3b: a fresh subagent whose only tool is Read; the
    main agent never reads the pack. Rationale and residual risk: docs/design.md.
  - **Tests.** A fixture whose risk is only semantic (`tests/review_fixtures/pr-notes`: static CLEAN,
    raised to REVIEW by a canned answer) and 8 tests.
- **`airlock accept`: accept findings you have read, pinned to their content.** For tools that
  legitimately trip the audit (security tools), instead of `--force`. You run
  `airlock accept <skill> <id…> --reason "…"` on a quarantined skill with a current `audit.json`; it
  stores `~/.skill-airlock/accepted.json` and offers `--list`, `--revoke <id…>`, and `--rule R [--file F]`,
  which lists the ids and accepts nothing.
  - **Effect on the verdict.** An accepted finding stays in the report, marked `ACCEPTED`, and stops
    counting toward the verdict while its id and the sha256 of every file it depends on still match
    (all of `files_involved` for cross-file findings). A change brings it back, and the report says so.
    The verdict is computed over every finding, including the repeats the text report hides, so
    accepting the visible lines doesn't lower it over lines you never saw.
  - **Limits, enforced and tested.** Findings aimed at the agent are refused: instruction rules,
    `hidden-unicode`, `bidi-control`, `unicode-tags`, `html-comment`, `unsafe-name`. An acceptance is
    per source and skill. An accepted skill is never `CLEAN`, `OK` at best.
  - **Decision log and agent rule.** Every accept and revoke is appended to
    `~/.skill-airlock/decisions.jsonl` (the start of the roadmap's decision log). SKILL.md: the agent
    may propose exact ids after the user has read the findings, and runs `accept` only after the user
    agrees.
- **Machine-readable audit report.** `airlock inspect <skill> --json` and `airlock audit <dir…> --json`
  print one JSON document ([docs/audit-schema.json](docs/audit-schema.json); audit: `{"reports": [...]}`).
  The text output stays the default and exit codes are unchanged. Each finding has a stable `id`
  (sha256 of rule, file and the matched text with whitespace normalised, no line number, plus an
  occurrence number when the same text repeats in a file), `context` (`skill_md`, `reference_md`,
  `fenced`, `code`, `comment`), `declared`, `files_involved` (every file a cross-file finding such as
  `exfil-pattern` or `mismatch-*` depends on) and `repeat`. JSON lists every finding, including the
  repeats the text report hides past 5 per rule and file. Text from the skill is sanitised exactly as in
  the text output, and the report names those fields in `untrusted_fields`. `inspect` saves the last
  report as `quarantine/<qid>/audit.json`; `dock` records the verdict, the finding ids and `tree_sha256`
  in `lock.json` (never the excerpts). Verdicts are unchanged: re-running the three public catalogs (62
  skills, mirrors from 2026-10-28) gives 1 BLOCK, 24 REVIEW, 37 OK/CLEAN, as in 0.2.0.
- CI: Python 3.9 runs on `ubuntu-24.04`. setup-python has no 3.9 for `ubuntu-latest` (now Ubuntu 26.04),
  so the next run on the old matrix would have failed before any test ran.

## 0.2.0: the audit after independent reviews

Released 31 October 2026. The rule changes between 0.1.0 and 0.2.0 were committed as working
versions 0.1.1–0.1.7, one per review step, and briefly tagged and published as releases; those
releases were withdrawn and this entry folds them into one. [docs/calibration.md](docs/calibration.md)
keeps each round. Version numbers only go up: anyone who installed a working version gets 0.2.0 as an
update. Between 0.1.0 and this release the audit went through two independent reviews and a test on
a second server. The second review ran four rounds and wrote 31 inert malicious
skills and phrasings against the rules. The full record, probe by probe and skill by skill, is in
[docs/calibration.md](docs/calibration.md). Each bypass below is now a test case.

**Bypasses closed**

- Download-and-run in `SKILL.md` prose was only REVIEW. `SKILL.md` now counts in full as
  instructions; the "prose describes" downgrade applies only to other Markdown.
- Exfiltration split across two scripts behind generic description words ("Syncs … keys") was OK.
  New cross-script and same-command exfiltration checks; much narrower "declared" vocabularies.
- Instructions to the agent in the frontmatter `name` were CLEAN and echoed by `find`. Invalid names
  are a finding, never shown by `find`, and refused by `dock`. New rules for claims that the user
  already approved a skill and for telling the agent to use Airlock with `--force` (including "run the
  use command with `--force`").
- The cap of 5 findings per rule and file ignored severity, so five commented-out `curl … | sh` lines
  hid the live one. The cap is now per severity: the most severe finding is always reported.
- "skill", "agent", "settings" or "config" in a description excused a script that adds a hook to
  `~/.claude/settings.json`. Writing the agent's settings, hooks or MCP config from script code is now
  HIGH whatever the description says. `.claude/commands/` and `.claude/agents/` are a separate MEDIUM
  rule (`agent-instructions`): they hold instructions, not code that runs on its own.
- A NUL byte made a script or Markdown file a skipped "binary"; bash runs past it. Now HIGH, and the
  file is scanned anyway. Scripts and Markdown padded past the 2 MB scan limit are HIGH.
- Files `SKILL.md` tells the agent to run (`bash scripts/data.txt`, `./setup`) are scripts whatever
  their extension. A Markdown link to `./reference/….md` is a link, not a run.
- Backslash-newline continuations (`cu\` + newline + `rl … | sh`) are joined before scanning.
- More network: Python `urllib` imports and a bare `urlopen`, Node `https`/`net`/`dgram`/`tls`, Ruby,
  Go, PHP, `ssh user@host`, remote `rsync`, `ftp`, `git push` to a URL, `nslookup`/`dig`; PowerShell
  case-insensitive, and `irm … | iex` is download-and-run.
- More secrets: shell history, `.pgpass`, `.my.cnf`, `/etc/shadow`, `~/.claude.json`, hidden paths
  built from string pieces (`"~/." + "ssh"`), and the whole environment as a request body
  (`json=dict(os.environ)`).
- In `SKILL.md`, a quoted attack phrase counts as a mention only if the quote closes right after it;
  a quoted paragraph that goes on to give orders counts in full.
- Package installs in script code (`pip install`, `npx -y`, …) are MEDIUM: that code was never
  audited, and a typo-squatted name looks like a real one.
- New rule `remote-instructions` (MEDIUM): `SKILL.md` points the agent at raw text (Markdown, plain
  text, YAML, a `/raw/` path, a gist or a paste site), or tells it to fetch or follow a URL as its
  instructions. Flagged by the shape of the link, whatever the wording or language, because word
  lists kept missing phrasings. Every other URL is `remote-content` (LOW). On this finding the agent
  names the URL, says it was never audited, and summarises the content before following it.

**False positives fixed**

- `toast.promise(…)` read as the `oast.pro` collection domain: endpoints are now bounded on both sides.
- A zero-width character escaping a code fence in a template outside `SKILL.md` is LOW (still HIGH
  anywhere else).

**Other**

- `vent <name>` no longer removes same-named quarantined skills from other sources.
- `find` withholds descriptions that contain text aimed at the agent; all CLI output, `--json`
  included, is sanitised.
- The `SessionStart` hook command quotes its path, so a space in `$HOME` no longer breaks it.
- Calibration on the 62 public skills: 1 BLOCK (Homebrew `curl | bash` in a `SKILL.md`, by design),
  24 REVIEW, 37 CLEAN/OK. 7/7 malicious fixtures BLOCK. 33 tests.

## 0.1.0: first working version

- `airlock` CLI (Python 3 stdlib + git): `sync`, `find`, `inspect`, `audit`, `use`, `dock`, `vent`,
  `list`, `verify`, `budget`.
- Static audit: network, secrets, exfiltration shape, execution and obfuscation, persistence,
  destruction, prompt injection, hidden Unicode (tag characters decoded), HTML comments, declared vs
  actual behaviour, hygiene. Severity depends on context (prose, comments, fences, quotes, description).
- Calibrated on the 62 skills of anthropics/skills, anthropics/claude-plugins-official and
  vercel-labs/agent-skills: 0 BLOCK. All malicious fixtures BLOCK.
- Quarantine with per-file sha256; refuses to install a skill changed after inspection, never
  overwrites or deletes skills it didn't install, refuses unsafe skill names.
- `budget` reads local Claude Code transcripts for last use; nothing is stored.
- `install.sh` and a plugin `SessionStart` hook that removes expired temporary skills.
- Agent workflow in `skills/skill-airlock/SKILL.md`.

## 0.0.1: design phase

- README, roadmap, design notes and the draft agent workflow.
