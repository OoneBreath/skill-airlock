"""Temporary: find what Seatbelt must allow for a process to start (macOS CI only; not a test)."""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "skill-airlock"))
import _sandbox  # noqa: E402

tmp = Path(tempfile.mkdtemp())
skill = tmp / "skill"
skill.mkdir()
(skill / "s.py").write_text("print('script ran')\n")
base = _sandbox.mac_profile
EXTRA = {
    "base": [],
    "+map-exec": ["(allow file-map-executable)"],
    "+prefs": ["(allow user-preference-read)"],
    "+mach-all": ["(allow mach-lookup)"],
    "+read-all": ["(allow file-read*)"],
    "+map+prefs+mach": ["(allow file-map-executable)", "(allow user-preference-read)", "(allow mach-lookup)"],
    "allow-default": ["(allow default)"],
}
cmds = {"true": ["/usr/bin/true"], "py": [sys.executable, "-I", "-c", "print('hi')"],
        "py-script": [sys.executable, "-I", str(skill / "s.py")]}
print("python:", sys.executable, os.path.realpath(sys.executable))
print("toolchain:", _sandbox.toolchain_dirs(sys.executable))
for name, extra in EXTRA.items():
    _sandbox.mac_profile = lambda spec, extra=extra: base(spec) + "\n".join(extra) + "\n"
    for cname, argv in cmds.items():
        work = tmp / f"w-{name}-{cname}"
        spec = _sandbox.spec_for(work, skill, extra_ro=_sandbox.toolchain_dirs(sys.executable))
        rc, to, so, se = _sandbox.run(argv, spec, capture=True)
        print(f"{name:<16} {cname:<10} rc={rc} out={so!r} err={se[-200:]!r}")
_sandbox.mac_profile = base
spec = _sandbox.spec_for(tmp / "w-show", skill, extra_ro=_sandbox.toolchain_dirs(sys.executable))
print("---- profile ----")
print(base(spec))
time.sleep(2)
print("---- denials for our processes ----")
out = subprocess.run(["log", "show", "--last", "5m", "--style", "compact", "--predicate", 'sender == "Sandbox"'],
                     capture_output=True, text=True).stdout
keep = [x for x in out.splitlines() if "deny" in x and any(k in x for k in ("python", "Python", "true(", "sandbox-exec"))]
seen = {}
for x in keep:
    k = x.split("deny", 1)[1][:160]
    seen[k] = seen.get(k, 0) + 1
for k, n in sorted(seen.items(), key=lambda kv: -kv[1])[:80]:
    print(f"{n:>4} deny{k}")
