"""Tests for `airlock gaps`: reading steps out of shell commands, finding repeated procedures, privacy, drafts.
Run: python3 -m unittest discover -s tests -v
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL = REPO / "skills" / "skill-airlock"
sys.path.insert(0, str(SKILL))
import _gaps  # noqa: E402

RELEASE = ["git tag v1.2.3 -m 'SECRETWORD notes'", "gh release create v1.2.3 --notes SECRETWORD",
           "sudo systemctl restart SECRETWORD.service", "curl -H 'X-Key: SECRETWORD' https://SECRETWORD.example"]


class Steps(unittest.TestCase):
    def check(self, cmd, *want):
        self.assertEqual(_gaps.steps_of(cmd), list(want), cmd)

    def test_labels(self):
        self.check("cd /x && git -C ../repo tag v1 && gh pr merge 12 --squash", "git tag", "gh pr merge")
        self.check("sudo -u bob systemctl restart kep.service", "systemctl restart")
        self.check("FOO=bar timeout 30 docker compose -f a.yml up -d", "docker compose up")
        self.check("npm run build 2>&1 | tail -5; caddy validate --config /etc/x", "npm run build", "caddy validate")
        self.check("venv/bin/python -m pytest -q && python3 tools/make-page.py slug", "python -m pytest", "make-page.py")
        self.check("rsync -a a/ b/ >/dev/null 2>/dev/null; rsync -a c/ d/", "rsync")

    def test_what_is_not_a_program(self):
        self.check("python3 - <<'PY'\ndeploy now\nPY\nrsync a b", "rsync")
        self.check("cat <<EOF | ssh host\nterraform apply\nEOF", "ssh")
        self.check("echo 'terraform apply; helm install' \"kubectl apply | x\"")
        self.check("for f in a b; do rsync $f x; done", "rsync")
        self.check("case $x in deploy) rsync a b ;; stop) true ;; esac", "rsync")
        self.check("ship() { rsync a b; }; ship", "rsync")
        self.check("# terraform apply\nrsync a b  # helm install", "rsync")
        self.check("curl -w '%{http_code}' x", "curl")
        self.check("if [ -f x ]; then rsync a b; fi", "rsync")

    def test_broken_input_does_not_raise(self):
        for cmd in ("", "'", '"', "<<", "<<EOF", "$(", "sudo", "sudo -u", "git", "gh", "python3 -m", "a=1", "\0", "timeout 5"):
            _gaps.steps_of(cmd)

    def test_a_wide_command_is_quick(self):
        start = datetime.now()
        for cmd in ("a" * 60000 + "(", "1" * 60000, "'\"" * 30000, "<<A\n" * 15000, "case x in " + "a|" * 30000):
            _gaps.steps_of(cmd)
        self.assertLess((datetime.now() - start).total_seconds(), 5)


class Gaps(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.home = self.tmp / "home"
        self.state = self.home / ".skill-airlock"
        self.logs = self.home / ".claude" / "projects" / "p"
        self.logs.mkdir(parents=True)
        self.n = 0

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def cli(self, *args):
        env = dict(os.environ, HOME=str(self.home), AIRLOCK_HOME=str(self.state))
        return subprocess.run([sys.executable, str(SKILL / "airlock"), *args], env=env, capture_output=True, text=True)

    def ok(self, *args):
        r = self.cli(*args)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def gaps(self, *args):
        return json.loads(self.ok("gaps", "--json", *args))["gaps"]

    def rec(self, days_ago, kind, content, **extra):
        self.n += 1
        ts = (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return dict({"type": kind, "uuid": f"u{self.n}", "timestamp": ts, "cwd": "/w/shop", "message": {"content": content}}, **extra)

    def turn(self, days_ago, cmds, skill=None, **extra):
        out = [self.rec(days_ago, "user", "ok SECRETWORD", **extra)]
        uses = [{"type": "tool_use", "name": "Bash", "input": {"command": c}} for c in cmds]
        if skill:
            uses.append({"type": "tool_use", "name": "Skill", "input": {"skill": skill}})
        return out + [self.rec(days_ago, "assistant", [u], **extra) for u in uses]

    def write(self, *turns, name="s"):
        with open(self.logs / f"{name}.jsonl", "a", encoding="utf-8") as fh:
            for t in turns:
                fh.writelines(json.dumps(r) + "\n" for r in t)

    def skill(self, name, body):
        d = self.home / ".claude" / "skills" / name
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: x\n---\n{body}\n")
        return d

    def test_found_on_three_days_in_order_and_without_private_text(self):
        self.write(*(self.turn(d, RELEASE) for d in (1, 3, 5)))
        g, = self.gaps()
        self.assertEqual(g["steps"], ["git tag", "gh release create", "systemctl restart", "curl"])
        self.assertEqual((g["days"], g["times"], g["projects"]), (3, 3, ["shop"]))
        for out in (self.ok("gaps"), self.ok("gaps", "--json"), self.ok("gaps", "--all")):
            self.assertNotIn("SECRETWORD", out)
        self.assertFalse(self.state.exists() and any(self.state.iterdir()), "a report stores nothing")

    def test_repeats_on_one_day_or_two_are_not_enough(self):
        self.write(*(self.turn(d, RELEASE) for d in (1, 1, 1, 2)))
        self.assertEqual(self.gaps(), [])
        self.assertEqual(len(self.gaps("--min-days", "2")), 1)
        self.assertEqual(self.cli("gaps", "--min-days", "1").returncode, 2)

    def test_looking_around_is_not_a_procedure(self):
        look = ["curl x", "docker ps", "systemctl status a", "git fetch", "gh pr view 1", "ls", "git tag"]
        self.write(*(self.turn(d, look) for d in (1, 3, 5)))
        self.assertEqual(self.gaps(), [])

    def test_steps_split_over_different_prompts_do_not_count_together(self):
        self.write(*(self.turn(d, [c]) for d in (1, 3, 5) for c in RELEASE))
        self.assertEqual(self.gaps(), [])

    def test_steps_seen_together_on_too_few_days_do_not_count(self):
        self.write(*(self.turn(d, RELEASE) for d in (1, 1, 1, 2)), *(self.turn(5, [c]) for c in RELEASE))
        self.assertEqual(self.gaps(), [])

    def test_a_background_notification_continues_the_turn(self):
        for d in (1, 3, 5):
            note = [self.rec(d, "user", "<task-notification>done</task-notification>"),
                    self.rec(d, "user", "resume", origin={"kind": "auto-continuation"}),
                    self.rec(d, "user", [{"type": "tool_result", "content": "x"}])]
            self.write(self.turn(d, RELEASE[:2]), note, self.turn(d, RELEASE[2:])[1:])
        self.assertEqual(len(self.gaps()), 1)

    def test_copies_subagents_and_old_records_do_not_count(self):
        one = self.turn(1, RELEASE)
        moved = [dict(r, timestamp=self.rec(d, "user", "x")["timestamp"]) for d in (3, 5) for r in one]
        self.write(one, moved)
        self.write(*(self.turn(d, RELEASE, isSidechain=True) for d in (3, 5)), name="agent")
        self.write(*(self.turn(d, RELEASE) for d in (200, 210)), name="old")
        self.assertEqual(self.gaps(), [])

    def test_a_procedure_done_with_a_skill_is_hidden(self):
        self.write(*(self.turn(d, RELEASE, skill="ship") for d in (1, 3)), self.turn(5, RELEASE))
        self.assertEqual(self.gaps(), [])
        self.assertIn("--all", self.ok("gaps"))
        self.assertEqual(self.gaps("--all")[0]["used_skill"], "ship")

    def test_an_installed_skill_that_names_the_steps_is_mentioned(self):
        self.write(*(self.turn(d, RELEASE) for d in (1, 3, 5)))
        self.skill("shipper", "Run `git tag vX`, then `gh release create vX`.")
        self.skill("other", "Digit taggers and releases.")
        self.assertEqual(self.gaps()[0]["similar_skills"], ["shipper"])

    def test_a_skills_own_tool_is_not_a_step(self):
        (self.skill("helper", "x") / "shipit.sh").write_text("true\n")
        self.write(*(self.turn(d, ["bash ~/.claude/skills/helper/shipit.sh", "git tag v1", "curl x"]) for d in (1, 3, 5)))
        self.assertEqual(self.gaps(), [])

    def test_variants_are_reported_once(self):
        extra = ["rsync a b", "npm run build"]
        self.write(*(self.turn(d, RELEASE + extra[: d % 3]) for d in range(1, 10)))
        self.assertEqual(len(self.gaps()), 1)

    def test_dismiss_survives_a_small_change_and_restore_undoes_it(self):
        self.write(*(self.turn(d, RELEASE) for d in (1, 3, 5)))
        gid = self.gaps()[0]["id"]
        self.ok("gaps", "--dismiss", gid)
        self.assertEqual(self.gaps(), [])
        self.write(*(self.turn(d, RELEASE + ["rsync a b"]) for d in (6, 7, 8, 9)))
        self.assertEqual(self.gaps(), [])
        self.assertIn(gid, self.ok("gaps", "--all"))
        self.ok("gaps", "--restore", gid)
        self.assertEqual(len(self.gaps()), 1)
        self.assertEqual(self.cli("gaps", "--restore", gid).returncode, 2)

    def test_draft_is_a_skeleton_that_inspect_and_dock_take(self):
        self.write(*(self.turn(d, RELEASE) for d in (1, 3, 5)))
        gid = self.gaps()[0]["id"]
        self.ok("gaps", "--draft", gid, "ship-it")
        path = self.state / "drafts" / "ship-it"
        text = (path / "SKILL.md").read_text()
        self.assertIn("1. `git tag`: TODO", text)
        self.assertNotIn("SECRETWORD", text)
        self.assertFalse((self.home / ".claude" / "skills").exists(), "a draft installs nothing")
        self.assertEqual(self.cli("gaps", "--draft", gid, "ship-it").returncode, 2)
        for bad in ("../x", "a/b", ".hid", ""):
            self.assertEqual(self.cli("gaps", "--draft", gid, bad).returncode, 2, bad)
        self.assertEqual(self.cli("gaps", "--draft", "ffffffff", "x").returncode, 2)
        self.ok("inspect", str(path))
        self.ok("dock", "ship-it", "--keep")
        self.assertTrue((self.home / ".claude" / "skills" / "ship-it" / "SKILL.md").is_file())

    def test_no_transcripts_and_damaged_lines(self):
        self.assertIn("No Claude Code transcripts", self.ok("gaps"))
        (self.logs / "x.jsonl").write_text('{"type":"user"\n[]\n1\n{"type":"user","message":"x"}\n'
                                           '{"type":"assistant","message":{"content":null}}\n{"message":{}}\n')
        self.ok("gaps")
        self.state.mkdir(exist_ok=True)
        (self.state / "gaps.json").write_text('{"dismissed": 5}')
        self.assertEqual(self.cli("gaps").returncode, 2)


if __name__ == "__main__":
    unittest.main()
