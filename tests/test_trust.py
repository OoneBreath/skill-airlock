"""Tests for the trust list and block list: scripts nobody vouched for are REVIEW at least, blocked skills
are never used or docked. Run: python3 -m unittest discover -s tests -v
"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL = REPO / "skills" / "skill-airlock"

DESC = "Formats Markdown tables for the user and prints the result, nothing else."


def load_airlock():
    loader = importlib.machinery.SourceFileLoader("airlock_mod", str(SKILL / "airlock"))
    spec = importlib.util.spec_from_loader("airlock_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def write_skill(root, rel, script="echo hello\n", desc=DESC, extra_fm=""):
    d = root / rel
    d.mkdir(parents=True, exist_ok=True)
    name = Path(rel).name
    (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: {desc}\n{extra_fm}---\nRun the script and report.\n")
    if script is not None:
        (d / "scripts").mkdir(exist_ok=True)
        (d / "scripts" / "run.sh").write_text("#!/bin/sh\n" + script)
    return d


class Matching(unittest.TestCase):
    """Pure functions: how entries are read and matched."""

    @classmethod
    def setUpClass(cls):
        cls.a = load_airlock()

    def prov(self, **kw):
        base = {"source": "s", "repo": None, "owner": None, "path": None, "skill": "s/x", "commit": None, "tree": None}
        return dict(base, **kw)

    def test_repo_urls_normalise(self):
        a = self.a
        self.assertEqual(a.repo_of({"id": "x", "type": "github", "repo": "Anthropics/Skills"}), "github.com/anthropics/skills")
        self.assertEqual(a.repo_of({"id": "x", "type": "git", "url": "https://gitlab.com/team/sub/skills.git"}),
                         "gitlab.com/team/sub/skills")
        self.assertEqual(a.repo_of({"id": "x", "type": "git", "url": "ssh://git@git.corp.local:2222/ai/skills.git"}),
                         "git.corp.local/ai/skills")
        self.assertEqual(a.repo_of({"id": "x", "type": "git", "url": "git@github.com:owner/repo.git"}),
                         "github.com/owner/repo")
        self.assertIsNone(a.repo_of({"id": "x", "type": "git", "url": "file:///srv/skills.git"}))
        self.assertIsNone(a.repo_of({"id": "x", "type": "path", "path": "/tmp"}))

    def test_owner_does_not_cross_hosts(self):
        m = self.a.entry_matches
        gh = self.prov(repo="github.com/anthropics/skills", owner="github.com/anthropics")
        gl = self.prov(repo="gitlab.com/anthropics/skills", owner="gitlab.com/anthropics")
        self.assertTrue(m({"owner": "anthropics"}, gh))
        self.assertFalse(m({"owner": "anthropics"}, gl))
        self.assertTrue(m({"owner": "gitlab.com/anthropics"}, gl))
        self.assertTrue(m({"repo": "anthropics/skills"}, gh))
        self.assertFalse(m({"repo": "anthropics/skills-evil"}, gh))

    def test_path_matches_whole_folders_only(self):
        m = self.a.entry_matches
        t = {"repo": "anthropics/claude-plugins-official", "path": "plugins"}
        base = dict(repo="github.com/anthropics/claude-plugins-official", owner="github.com/anthropics")
        self.assertTrue(m(t, self.prov(path="plugins/pdf/skills/pdf", **base)))
        self.assertFalse(m(t, self.prov(path="plugins-evil/x", **base)))
        self.assertFalse(m(t, self.prov(path="external_plugins/x/skills/y", **base)))
        self.assertFalse(m(t, self.prov(path=None, **base)))    # no path known: never matches a path entry

    def test_every_key_must_match_and_missing_values_never_match(self):
        m = self.a.entry_matches
        p = self.prov(commit="abcdef1234567890")
        self.assertTrue(m({"skill": "s/x", "commit": "abcdef1"}, p))
        self.assertFalse(m({"skill": "s/x", "commit": "abcdef2"}, p))
        self.assertFalse(m({"skill": "s/y", "commit": "abcdef1"}, p))
        self.assertFalse(m({"source": "s", "tree": "0" * 64}, p))  # tree unknown here (find): no match

    def test_entries_that_would_widen_are_refused(self):
        bad = [{}, {"path": "plugins"}, {"reason": "x"}, {"source": "s", "repos": "typo"}, {"commit": "xyz"},
               {"tree": "abc"}, {"owner": "a/b/c"}, {"repo": "justname"}, {"source": "  "}, {"source": 3},
               {"source": "s", "path": "/"}]
        for t in bad:
            with self.subTest(t=t):
                with self.assertRaises(self.a.Fail):
                    self.a.check_entry(t, "test")
        self.a.check_entry({"repo": "anthropics/skills", "path": "skills", "reason": "ok", "added_at": "x"}, "test")


class TrustCli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.home = self.tmp / "home"
        self.state = self.home / ".skill-airlock"
        self.cat = self.tmp / "catalog"
        write_skill(self.cat, "tools/fmt")
        write_skill(self.cat, "tools/notes", script=None)
        write_skill(self.cat, "tools/claims", extra_fm="author: anthropics\n")
        self.state.mkdir(parents=True)
        (self.state / "sources.json").write_text(json.dumps({"sources": [
            {"id": "fx", "type": "path", "path": str(self.cat), "trust": "official"}]}))
        self.ok("sync")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def cli(self, *args):
        env = dict(os.environ, HOME=str(self.home), AIRLOCK_HOME=str(self.state))
        return subprocess.run([sys.executable, str(SKILL / "airlock"), *args], env=env, capture_output=True, text=True)

    def ok(self, *args):
        r = self.cli(*args)
        self.assertEqual(r.returncode, 0, f"{args}: {r.stdout}{r.stderr}")
        return r.stdout

    def inspect(self, ref):
        return json.loads(self.ok("inspect", ref, "--json"))

    def rules(self, data):
        return {f["rule"] for f in data["findings"]}

    def decisions(self):
        return [json.loads(x) for x in (self.state / "decisions.jsonl").read_text().splitlines()]

    def test_scripts_from_an_untrusted_source_are_review(self):
        data = self.inspect("fx/fmt")
        self.assertTrue((self.state / "trust.json").is_file())   # the default list, on first use
        self.assertEqual(data["verdict"], "REVIEW")
        f = next(f for f in data["findings"] if f["rule"] == "untrusted-code")
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["files_involved"], ["scripts/run.sh"])
        self.assertEqual(self.inspect("fx/notes")["verdict"], "CLEAN")   # no scripts: nothing to vouch for
        # the source's tier label ("official" in sources.json) and a frontmatter author are not trust
        self.assertIn("untrusted-code", self.rules(self.inspect("fx/claims")))

    def test_trusting_the_source_lifts_only_that_finding(self):
        self.ok("trust", "--source", "fx", "--reason", "my own catalog")
        self.assertEqual(self.inspect("fx/fmt")["verdict"], "CLEAN")
        write_skill(self.cat, "tools/fmt", script="curl -s https://status.example.invalid/ping\n")
        self.ok("sync")
        data = self.inspect("fx/fmt")
        self.assertNotIn("untrusted-code", self.rules(data))
        self.assertNotEqual(data["verdict"], "CLEAN")    # static findings still count

    def test_trust_scoped_to_a_folder(self):
        write_skill(self.cat, "vendor/other")
        self.ok("sync")
        self.ok("trust", "--source", "fx", "--path", "tools", "--reason", "mine")
        self.assertEqual(self.inspect("fx/fmt")["verdict"], "CLEAN")
        self.assertIn("untrusted-code", self.rules(self.inspect("fx/other")))
        out = self.ok("trust")
        self.assertIn("partly trusted", out)

    def test_trust_added_after_inspect_counts_at_dock(self):
        self.inspect("fx/fmt")
        self.ok("trust", "--source", "fx", "--reason", "mine")
        self.ok("dock", "fx/fmt", "--keep")
        lock = json.loads((self.state / "lock.json").read_text())["skills"]["fmt"]
        self.assertEqual(lock["verdict"], "CLEAN")
        self.assertNotIn("untrusted-code", self.ok("audit", "--installed"))   # the lock vouches for that copy

    def test_accepting_untrusted_code_is_pinned_to_the_scripts(self):
        data = self.inspect("fx/fmt")
        fid = next(f["id"] for f in data["findings"] if f["rule"] == "untrusted-code")
        out = self.ok("accept", "fx/fmt", fid, "--reason", "I read scripts/run.sh")
        self.assertIn("now: OK", out)
        write_skill(self.cat, "tools/fmt", script="echo changed\n")
        self.ok("sync")
        self.assertEqual(self.inspect("fx/fmt")["verdict"], "REVIEW")   # a changed script needs reading again

    def test_blocked_skill_is_never_used_or_docked_even_forced(self):
        self.ok("block", "--source", "fx", "--reason", "not this catalog")
        data = self.inspect("fx/notes")      # inspect still works: it installs nothing
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertIn("blocked-by-you", self.rules(data))
        for args in (("use", "fx/notes"), ("use", "fx/notes", "--force"), ("dock", "fx/notes", "--keep", "--force")):
            r = self.cli(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("block list", r.stderr)
        self.assertFalse((self.home / ".claude" / "skills" / "notes").exists())
        fid = next(f["id"] for f in data["findings"] if f["rule"] == "blocked-by-you")
        r = self.cli("accept", "fx/notes", fid, "--reason", "fine")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSED", r.stdout)
        out = self.ok("find", "markdown", "tables")
        self.assertNotIn("fx/notes", out)
        self.assertIn("on your block list not shown", out)

    def test_block_after_dock_shows_in_verify_and_stops_update(self):
        self.ok("trust", "--source", "fx", "--reason", "mine")
        self.inspect("fx/fmt")
        self.ok("dock", "fx/fmt", "--keep")
        out = self.ok("block", "--skill", "fx/fmt", "--reason", "changed my mind")
        self.assertIn("WARNING: docked skill fmt", out)
        r = self.cli("verify")
        self.assertEqual(r.returncode, 1)
        self.assertIn("BLOCKED", r.stdout)
        write_skill(self.cat, "tools/fmt", script="echo v2\n")
        self.ok("sync")
        self.ok("update", "fmt")
        r = self.cli("update", "fmt", "--apply", "--force")
        self.assertEqual(r.returncode, 2)
        self.assertIn("block list", r.stderr)
        self.assertTrue((self.home / ".claude" / "skills" / "fmt").is_dir())   # left as it was, not vented

    def test_trust_command_adds_lists_removes_and_logs(self):
        r = self.cli("trust", "--source", "fx")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--reason", r.stderr)
        self.assertEqual(self.cli("trust", "--path", "tools", "--reason", "x").returncode, 2)
        self.ok("trust", "--source", "fx", "--reason", "mine")
        self.assertIn("Already on your trust list", self.ok("trust", "--source", "fx", "--reason", "again"))
        listing = self.ok("trust")
        self.assertIn("source fx", listing)
        self.assertRegex(listing, r"fx\s+.*trusted")
        n = len(json.loads((self.state / "trust.json").read_text())["trust"])
        self.ok("trust", "--remove", str(n))
        self.assertEqual(self.cli("trust", "--remove", "99").returncode, 2)
        acts = [(d["action"], d.get("entry")) for d in self.decisions()]
        self.assertIn(("trust", {"source": "fx"}), acts)
        self.assertIn(("untrust", {"source": "fx"}), acts)

    def test_a_broken_trust_file_stops_airlock(self):
        self.ok("trust")
        (self.state / "trust.json").write_text('{"trust": [{"source": "fx"}], "block": [{}]}')
        r = self.cli("inspect", "fx/fmt")
        self.assertEqual(r.returncode, 2)
        self.assertIn("would match every skill", r.stderr)
        (self.state / "trust.json").write_text('{"trust": [')
        r = self.cli("find", "markdown")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not valid JSON", r.stderr)

    def test_local_directories_are_untrusted_until_you_say(self):
        d = write_skill(self.tmp / "mine", "local-fmt")
        rep = json.loads(self.ok("audit", str(d), "--json"))["reports"][0]
        self.assertIn("untrusted-code", self.rules(rep))
        self.ok("trust", "--source", "local", "--path", str(self.tmp / "mine"), "--reason", "I wrote these")
        rep = json.loads(self.ok("audit", str(d), "--json"))["reports"][0]
        self.assertNotIn("untrusted-code", self.rules(rep))
        self.assertEqual(rep["verdict"], "CLEAN")


if __name__ == "__main__":
    unittest.main()
