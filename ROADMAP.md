# Roadmap

Ordered by what makes the tool useful soonest. Versions are targets, not promises.

## v0.1: find, vet, use, vent ✓

- [x] `airlock sync`: shallow mirrors of `github` / `git` sources, `path` sources indexed in place
- [x] `airlock find`: offline keyword search over the local index; the agent judges fit
- [x] `airlock inspect`: quarantine copy, sha256 per file, static audit with evidence
- [x] `airlock audit`: audit any directory in place, or `--installed` for everything you have
- [x] `airlock use`: `once` mode, nothing installed
- [x] `airlock dock --temp | --keep`: install into Claude Code and the shared `~/.agents/skills/`
- [x] `airlock vent`: remove what Airlock installed; `--expired` from a SessionStart hook
- [x] `airlock verify`: installed files against the lock
- [x] `airlock budget`: per-session token cost, unused skills (local transcripts), overlaps
- [x] Context-aware severity, calibrated on all 62 skills of three public catalogs
- [x] Tests, including malicious fixtures (exfiltration, hidden instructions, persistence, obfuscation)

## v0.2: the audit after independent reviews ✓

- [x] Bypasses found by two independent reviews closed, each kept as a test case (31 probes in the
      second review alone); known limits such as string building stay REVIEW. See
      [docs/calibration.md](docs/calibration.md)
- [x] Remote instructions flagged by the shape of the link, not only by wording
- [x] Files `SKILL.md` runs are audited as scripts, whatever their name
- [x] CI on Ubuntu and macOS, Python 3.9 and 3.12

## v0.3–v0.4: keep it under control

- [x] Machine-readable audit report: `inspect --json`, `audit --json`, [docs/audit-schema.json](docs/audit-schema.json),
      stable finding ids (the base for `update`, accepted findings and the decision log)
- [x] `airlock update` (0.4.0): show the diff against the pinned commit and **what the audit says now that it
      didn't before** (e.g. "new network access in scripts/sync.sh"); installs only on `--apply`, exactly
      the copy the report showed
- [x] Trust list and block list (0.4.0; `airlock trust` / `airlock block`: source, owner, repo, folder, skill,
      commit, exact tree). A skill with scripts no trust entry matches is REVIEW at least, whatever the
      static rules find: they can be evaded. Blocked skills are never used or docked, even with `--force`
- [x] Skills inside plugins: the plugin's hooks, MCP servers and hook scripts are audited with the skill
- [x] What the audit did not read is listed (`not_scanned`); remote-package instructions in prose are flagged
- [x] Semantic review by a fresh, Read-only subagent (`review-pack` / `review-check`); it can only raise the verdict
- [x] Accepted findings, pinned to their content (`airlock accept`), for tools that legitimately trip the audit
- [x] Decision log: who approved which skill, at which commit and audit verdict, for how long, and
      when and why it was vented. `decisions.jsonl` records every accept, revoke, dock (commit,
      verdict, mode, expiry, forced), update (from/to commit, new finding ids, forced), vent
      (expired or by hand), run, trust and block; `airlock log` reads it
- [ ] Profiles: a named set of skills per project or kind of work, switched in one command
- [ ] Plugin and built-in skills in `budget`
- [x] Usage counts per skill in `budget` (not just last use)

## v0.5: learn from use

- [x] Sandboxed runs on Linux: `airlock run` (Landlock + seccomp + rlimits, no root, no `bwrap`, no user
      namespaces): no network, environment from an allowlist, read-only skill and toolchain, writes only
      in a fresh work dir, no access to `~/.ssh` and the like, CPU/memory/process/file/time limits;
      probed before every run, and a refusal naming the missing control otherwise. `bwrap` was the
      plan, but Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns = 1`, so it often can't
      start. Instructions the agent follows from SKILL.md can't be sandboxed this way; scripts can.
- [x] Sandboxed runs on macOS: `sandbox-exec` with a profile generated per run (files, network, no
      child processes, signals only to itself), kernel limits, and a memory watchdog because macOS
      enforces no memory limit; probed before every run like on Linux

- [x] Local ratings ledger: "worked 24×, failed 2×" per skill and task type, no central server
      (`airlock rate`, `airlock ratings`); `find` shows it and ranks by it a little; a skill that
      asks to be rated is flagged. Project Brain can keep `ratings --json` in a project's memory
- [x] Gap detection: a procedure you repeat that no skill covers, with an offer to draft one (`airlock gaps`)
- [ ] Fork & adapt: a local copy tuned to you, tracking upstream so updates still show a diff
- [ ] More agents: Gemini CLI, Cursor, Copilot, OpenCode, …, after checking each one's docs
- [ ] `fork` mode for agents that can run a skill in a sub-agent

## Later / maybe

- Local trust signals next to the audit (source tier, pinned commit, age, your own history).
  Deliberately no single "trust score": a number hides the evidence the audit is there to show.
- Session distillation: turn a successful session into a new skill draft
- Skill chains: an ordered set of skills for a larger task
- Sync approved skills across your machines via a private git repo
