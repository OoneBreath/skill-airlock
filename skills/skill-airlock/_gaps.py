"""Gap detection: procedures you repeat that no skill covers.

Reads local Claude Code transcripts in place and stores nothing. The signal is which programs the agent
ran in one turn (`git tag`, `gh release create`, ...), never what you wrote and never a command's
arguments, so nothing private can end up in the output. Words from prompts were tried and dropped: the
prompt that starts a procedure is often just "ok".
"""
import collections
import datetime as dt
import hashlib
import json
import os
import re
import time

# Prefixes in front of the program that matters.
WRAPPERS = {"sudo", "env", "time", "timeout", "nohup", "nice", "exec", "command", "builtin", "do", "then", "else",
            "elif", "if", "while", "until", "!"}
WRAPPER_ARGS = {"sudo": {"-u", "-g"}, "timeout": {"-s", "-k"}, "nice": {"-n"}, "env": {"-u"}}
INTERPRETERS = {"python", "python3", "node", "bash", "sh", "zsh", "ruby", "perl"}
# Programs whose first word says what they do, and those that need a second one.
SUBCOMMANDS = {"git", "docker", "podman", "systemctl", "npm", "pnpm", "yarn", "npx", "gh", "glab", "pip", "pip3", "uv",
               "cargo", "go", "caddy", "kubectl", "helm", "terraform", "make", "apt", "apt-get", "brew", "aws",
               "gcloud", "az", "fly", "vercel", "wrangler", "ollama", "dotnet", "bundle", "rails"}
TWO_LEVELS = {"gh", "glab", "docker compose", "npm run", "pnpm run", "yarn run", "aws", "gcloud", "az", "uv run"}
VALUE_FLAGS = {"-C", "-c", "-f", "-F", "-H", "-n", "-p", "-R", "-u", "--context", "--namespace", "--file", "--prefix",
               "--project", "--repo", "--profile", "--region"}
# Everyday commands that say nothing about the task.
NOISE = set("""cd ls cat echo grep egrep rg sed head tail awk find wc sort uniq printf true false test rm mkdir rmdir cp mv
ln sleep for case esac done fi break continue exit return wait export set unset source cut tr tee chmod chown which type
kill pkill pgrep ps date pwd read xargs stat diff cmp touch file du df free uptime seq jq base64 basename dirname realpath
readlink mktemp less more man id whoami hostname uname local eval trap shift tar gzip gunzip unzip zip md5sum sha256sum
column comm nl od xxd strings tmux ss top python python3 node bash sh zsh ruby perl git docker systemctl npm gh pip""".split())
NOISE |= {"git " + s for s in "status log diff add show commit push branch rev-parse remote ls-files ls-remote config "
          "stash blame grep reset restore rm mv init clean check-ignore cat-file rev-list describe reflog".split()}
# Steps that look or move around rather than do: they can be part of a procedure but never make one.
WEAK = {"curl", "wget", "ssh", "journalctl", "sqlite3", "psql", "gh api", "gh auth status", "npm ls", "pip list", "pip show",
        "npm view", "apt list", "install", "python -m http.server", "python -m py_compile", "python -m json.tool", "kubectl get", "kubectl logs", "kubectl describe"}
WEAK |= {"git " + s for s in "fetch checkout switch pull merge worktree clone rebase archive".split()}
WEAK |= {"docker " + s for s in "ps logs images inspect stats port top info version".split()}
WEAK |= {"docker compose " + s for s in "ps logs config".split()}
WEAK |= {"systemctl " + s for s in "is-active is-enabled status cat show list-units list-timers list-unit-files".split()}
WEAK_LAST = {"view", "list", "checks", "diff", "watch", "status"}      # gh pr view, gh run watch, ...
MAX_TURNS, MAX_CANDIDATES, MAX_COMMAND = 1500, 3000, 50000

_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1([^\n]*)\n.*?(?:^\s*\2\s*$|\Z)", re.S | re.M)
_QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", re.S)
_REDIRECT = re.compile(r"(?:\d?|&)(?:>>?|<)(?:&\d|&-|\s*[^\s;|&()<>]+)")
_PROGRAM = re.compile(r"[A-Za-z][\w.+-]{1,39}")
_SUB = re.compile(r"[a-z][a-z:-]{1,23}")
_SCRIPT = re.compile(r"\.(?:py|js|mjs|cjs|ts|sh|rb|pl)$")


def steps_of(cmd):
    """The programs a shell command runs, in order, as short labels without arguments. A rough reading, not
    a shell parser: what it can't place, it leaves out."""
    cmd = _HEREDOC.sub(lambda m: m.group(3) + "\n", cmd[:MAX_COMMAND].replace("\\\n", " "))
    cmd = _QUOTED.sub(lambda m: m.group()[1:-1] if re.fullmatch(r"[\w./~$-]+", m.group()[1:-1]) else "\0", cmd)
    cmd = re.sub(r"(?m)(^|\s)#.*$", r"\1", cmd)
    functions = set(re.findall(r"(?<![\w-])([\w-]{1,60})[ \t]?\([ \t]?\)", cmd))
    if re.search(r"\bcase\b", cmd):
        cmd = re.sub(r"(^|;;|\bin\b)\s*[^\s()]+\)", r"\1 ; ", cmd, flags=re.M)
    cmd = _REDIRECT.sub(" ", cmd)
    out = []
    for seg in re.split(r"[;&|\n()`]+|(?<!\S)[{}](?!\S)", cmd):
        label = _label(seg.split())
        if label and label not in functions and label not in NOISE and label not in out:
            out.append(label)
    return out


def _label(tok):
    while tok:
        if re.match(r"\w+=", tok[0]) or tok[0] == "$":
            tok = tok[1:]
        elif tok[0] in WRAPPERS:
            takes, tok = WRAPPER_ARGS.get(tok[0], ()), tok[1:]
            while tok and (tok[0].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", tok[0])):
                tok = tok[2:] if tok[0] in takes else tok[1:]
        else:
            break
    if not tok:
        return None
    prog, args = os.path.basename(tok[0]), tok[1:]
    if not _PROGRAM.fullmatch(prog):
        return None
    if prog in INTERPRETERS:
        if args[:1] == ["-m"] and len(args) > 1 and re.fullmatch(r"[a-z][a-z_.]{1,30}", args[1]):
            return f"python -m {args[1]}"
        for a in args:
            if not a.startswith("-"):
                name = os.path.basename(a)
                return name if _SCRIPT.search(name) and _PROGRAM.fullmatch(name) else None
        return None
    if prog not in SUBCOMMANDS:
        return prog
    label, i = prog, 0
    while i < len(args):
        a = args[i]
        i += 2 if a in VALUE_FLAGS else 1
        if a.startswith("-"):
            continue
        if not _SUB.fullmatch(a):
            break
        label += " " + a
        if label not in TWO_LEVELS and (prog not in TWO_LEVELS or label.count(" ") >= 2):
            break
    return label


def is_weak(step):
    return step in WEAK or (step.split()[0] in ("gh", "glab") and step.split()[-1] in WEAK_LAST)


def _is_prompt(rec):
    """Did a person start a new turn here? Background notifications and summaries continue the old one."""
    if rec.get("type") != "user" or rec.get("isMeta") or rec.get("isCompactSummary") or rec.get("toolUseResult"):
        return False
    origin = rec.get("origin")
    if isinstance(origin, dict) and origin.get("kind") not in (None, "human"):
        return False
    content = (rec.get("message") or {}).get("content")
    if isinstance(content, list):
        if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
            return False
        content = " ".join(str(b.get("text") or "") for b in content if isinstance(b, dict))
    return isinstance(content, str) and bool(content.strip()) and not content.lstrip().startswith("<task-notification")


def read_turns(root, days, names_in):
    """One record per prompt: the day, the project folder, the steps the agent ran, the skills it used."""
    turns, seen, cutoff = [], set(), time.time() - days * 86400
    if not root.is_dir():
        return turns
    first = dt.datetime.fromtimestamp(cutoff, dt.timezone.utc).strftime("%Y-%m-%d")
    for f in sorted(root.rglob("*.jsonl")):
        try:
            if f.stat().st_mtime < cutoff:
                continue
            fh = open(f, encoding="utf-8", errors="replace")
        except OSError:
            continue
        turn = None
        with fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict) or rec.get("isSidechain") or not isinstance(rec.get("message"), dict):
                    continue
                uid, day = rec.get("uuid"), str(rec.get("timestamp") or "")[:10]
                if uid and uid in seen:        # copied into a resumed session
                    continue
                seen.add(uid)
                if day < first:
                    continue
                if _is_prompt(rec):
                    turn = {"day": day, "project": os.path.basename(str(rec.get("cwd") or "").rstrip("/")),
                            "steps": [], "skills": set(names_in(rec))}
                    turns.append(turn)
                elif rec.get("type") == "assistant" and turn is not None:
                    turn["skills"].update(names_in(rec))
                    content = rec["message"].get("content")
                    for b in content if isinstance(content, list) else []:
                        if isinstance(b, dict) and b.get("type") == "tool_use" and b.get("name") == "Bash":
                            cmd = (b.get("input") or {}).get("command")
                            for s in steps_of(cmd) if isinstance(cmd, str) else ():
                                if s not in turn["steps"]:
                                    turn["steps"].append(s)
    return turns


def gap_id(steps):
    return hashlib.sha256("\n".join(sorted(steps)).encode()).hexdigest()[:8]


def overlap(a, b):
    """Share of the smaller set that is also in the other."""
    a, b = set(a), set(b)
    return len(a & b) / min(len(a), len(b)) if a and b else 0.0


def find_gaps(turns, min_days=3, min_steps=3, bundled=()):
    """Sets of steps that came back together on `min_days` different days, best first. A set needs two steps
    that do something, not just look; sets that mostly repeat a better one are left out."""
    bundled = set(bundled)
    turns = [dict(t, steps=[s for s in t["steps"] if s.split()[0] not in bundled]) for t in turns]
    on = collections.defaultdict(set)
    for t in turns:
        for s in t["steps"]:
            on[s].add(t["day"])
    names = sorted(s for s in on if len(on[s]) >= min_days)
    bit = {s: 1 << i for i, s in enumerate(names)}
    strong = sum(b for s, b in bit.items() if not is_weak(s))
    count = lambda m: bin(m).count("1")      # noqa: E731  (int.bit_count needs 3.10)
    ok = lambda m: count(m) >= min_steps and count(m & strong) >= 2      # noqa: E731
    rows = []
    for t in sorted(turns, key=lambda t: t["day"], reverse=True):
        m = sum(bit[s] for s in t["steps"] if s in bit)
        if ok(m):
            rows.append((m, t))
    rows = rows[:MAX_TURNS]
    pairs = collections.Counter()
    for i, (a, ta) in enumerate(rows):
        for b, tb in rows[:i]:
            if ta["day"] != tb["day"] and ok(a & b):
                pairs[a & b] += 1
    found = []
    for m, _ in sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_CANDIDATES]:
        hits = [t for r, t in rows if r & m == m]
        days = {t["day"] for t in hits}
        if len(days) >= min_days:
            found.append((len(days) * min(count(m & strong), 5), count(m), m, days, hits))
    found.sort(key=lambda x: (-x[0], -x[1], x[2]))
    out = []
    for _, _, m, days, hits in found:
        steps = [s for s in names if bit[s] & m]
        if any(overlap(steps, g["steps"]) >= 0.5 for g in out):
            continue
        place = {s: sorted(t["steps"].index(s) for t in hits)[len(hits) // 2] for s in steps}
        steps.sort(key=lambda s: (place[s], s))
        also = collections.Counter(s for t in hits for s in t["steps"] if s not in steps)
        skills = collections.Counter(s for t in hits for s in t["skills"])
        top = skills.most_common(1)
        out.append({"id": gap_id(steps), "steps": steps, "days": len(days), "times": len(hits),
                    "last": max(days), "projects": [p for p, _ in collections.Counter(
                        t["project"] for t in hits if t["project"]).most_common(3)],
                    "often_also": [s for s, n in also.most_common(6) if n * 2 >= len(hits)],
                    "used_skill": top[0][0] if top and top[0][1] * 2 >= len(hits) else None})
    return out


def names_steps(text, steps):
    """How many of the steps that do something a skill's text names, as a share."""
    doing = [s for s in steps if not is_weak(s)]
    hit = sum(bool(re.search(r"(?<![\w-])" + r"\b[^\n]{0,60}?\b".join(map(re.escape, s.split())) + r"(?![\w-])", text))
              for s in doing)
    return hit / len(doing) if doing else 0.0


def draft_text(name, gap):
    lines = ["---", f"name: {name}", "description: >-",
             "  TODO: what this procedure does, and \"Use when ...\" with the words you would really say.", "---", "",
             f"# {name}", "",
             f"Drafted by `airlock gaps` from a procedure seen on {gap['days']} days. Only the program names below come",
             "from those sessions; every TODO has to be filled in and checked before this is installed.", "",
             "## Before you start", "", "- TODO: what must be true first, and what to stop and ask about.", "", "## Steps", ""]
    lines += [f"{i}. `{s}`: TODO exact command, and how to tell it worked." for i, s in enumerate(gap["steps"], 1)]
    if gap["often_also"]:
        lines += ["", "Often in the same turn: " + ", ".join(f"`{s}`" for s in gap["often_also"]) + ". TODO keep or drop."]
    lines += ["", "## Done when", "", "- TODO: the check that proves the result, from the outside where possible.", ""]
    return "\n".join(lines)
