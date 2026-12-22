"""Sandboxed runs of a skill's own scripts. Python stdlib + ctypes; no helper binaries.

Linux only for now: Landlock (files), seccomp (network and syscalls that reach other processes or the
kernel), resource limits, and an environment rebuilt from an allowlist. Every control is either
enforced and checked by a probe before the script starts, or the script does not run. No user
namespaces are needed, so Ubuntu's AppArmor restriction on them (24.04+) doesn't matter.

What it does not cover: instructions the agent follows from SKILL.md (they are not a process), and
on kernels before 6.12 signals to the user's other processes (Landlock can scope them only from ABI 6).
"""
import ctypes
import os
import platform
import resource
import signal
import struct
import subprocess
import sys

# ---------- what the kernel offers ----------

SYSCALLS = {   # denied with EPERM; numbers from each architecture's syscall table
    "x86_64": {"socket": 41, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "bpf": 321,
               "perf_event_open": 298, "keyctl": 250, "add_key": 248, "request_key": 249, "unshare": 272,
               "setns": 308, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427},
    "aarch64": {"socket": 198, "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271, "bpf": 280,
                "perf_event_open": 241, "keyctl": 219, "add_key": 217, "request_key": 218, "unshare": 97,
                "setns": 268, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427},
}
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
LL_CREATE, LL_ADD, LL_RESTRICT = 444, 445, 446          # the same on every architecture
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1, 2, 4, 8
FS_V1 = (1 << 13) - 1
FS_REFER, FS_TRUNCATE, FS_IOCTL_DEV = 1 << 13, 1 << 14, 1 << 15
NET_BIND_TCP, NET_CONNECT_TCP = 1, 2
SCOPE_ABSTRACT_UNIX, SCOPE_SIGNAL = 1, 2
PR_SET_NO_NEW_PRIVS, PR_GET_SECCOMP, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 21, 22, 2

DEFAULT_RO = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/sys/devices/system/cpu"]
DEV_RO, DEV_RW = ["/dev/zero", "/dev/urandom", "/dev/random"], ["/dev/null"]
DEFAULT_LIMITS = {"cpu": 60, "wall": 300, "mem_mb": 1024, "procs": 256, "fsize_mb": 256, "nofile": 256}


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def machine():
    m = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)


def landlock_abi():
    """The Landlock ABI version the kernel offers, 0 if none (or not Linux)."""
    if sys.platform != "linux" or machine() not in SYSCALLS:
        return 0
    try:
        v = _libc().syscall(LL_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    except (OSError, AttributeError):
        return 0
    return max(int(v), 0)


def seccomp_available():
    if sys.platform != "linux" or machine() not in SYSCALLS:
        return False
    try:
        return _libc().prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


def controls():
    """[(name, enforced, how or why not)]: what a run would enforce here, required ones first."""
    if sys.platform != "linux":
        why = ("macOS: not yet. sandbox-exec could enforce files and network, but macOS enforces no memory "
               "limit" if sys.platform == "darwin" else f"{sys.platform}: not supported")
        return [("platform", False, why)]
    m = machine()
    if m not in SYSCALLS:
        return [("platform", False, f"Linux on {m}: only x86_64 and aarch64 are supported")]
    abi, sec = landlock_abi(), seccomp_available()
    files = (f"Landlock ABI {abi}: read the toolchain, the skill and paths you name; write only the work dir"
             if abi >= 3 else
             f"needs Landlock ABI 3 (Linux 6.2+) to control truncation too; this kernel has "
             + (f"ABI {abi}" if abi else "no Landlock (or it is not in the LSM list)"))
    net = ("seccomp: no sockets at all (TCP, UDP, Unix, raw)" + ("; Landlock also denies TCP" if abi >= 4 else "")
           if sec else "seccomp is not available")
    return [
        ("files", abi >= 3, files),
        ("network", sec, net),
        ("syscalls", sec, "seccomp: no ptrace, process_vm_*, io_uring, bpf, perf events, keyrings, namespaces"
         if sec else "seccomp is not available"),
        ("environment", True, "rebuilt from PATH, LANG, TERM; HOME, TMPDIR and caches inside the work dir"),
        ("limits", True, "CPU seconds, memory (data segment), processes and threads, file size, open files, "
                         "wall clock"),
        ("signals", abi >= 6, "Landlock ABI 6: no signals to processes outside the sandbox" if abi >= 6 else
         "not isolated before Linux 6.12: the script can signal (e.g. stop) your other processes; it can't "
         "read them"),
    ]


def missing():
    """Required controls that can't be enforced here (signals is reported, not required)."""
    return [(n, why) for n, ok, why in controls() if not ok and n != "signals"]


# ---------- applying it, in the child between fork and exec ----------

def _landlock(abi, ro_dirs, rw_dirs, ro_files, rw_files):
    libc = _libc()
    fs = FS_V1 | (FS_REFER if abi >= 2 else 0) | (FS_TRUNCATE if abi >= 3 else 0) | (FS_IOCTL_DEV if abi >= 5 else 0)
    if abi >= 6:
        attr = struct.pack("QQQ", fs, NET_BIND_TCP | NET_CONNECT_TCP, SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL)
    elif abi >= 4:
        attr = struct.pack("QQ", fs, NET_BIND_TCP | NET_CONNECT_TCP)
    else:
        attr = struct.pack("Q", fs)
    buf = ctypes.create_string_buffer(attr, len(attr))
    rfd = libc.syscall(LL_CREATE, buf, ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    if rfd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
    file_rights = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV

    def rule(path, rights):
        try:
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError:
            return                       # a path that doesn't exist here grants nothing
        try:
            if not os.path.isdir(path):
                rights &= file_rights
            raw = ctypes.create_string_buffer(struct.pack("=Qi", rights & fs, pfd), 12)
            if libc.syscall(LL_ADD, ctypes.c_int(rfd), ctypes.c_int(1), raw, ctypes.c_uint32(0)) != 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule {path}")
        finally:
            os.close(pfd)
    read = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
    for p in ro_dirs:
        rule(p, read)
    for p in ro_files:
        rule(p, FS_READ_FILE)
    for p in rw_files:
        rule(p, FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE)
    for p in rw_dirs:
        rule(p, fs)
    if libc.syscall(LL_RESTRICT, ctypes.c_int(rfd), ctypes.c_uint32(0)) != 0:
        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    os.close(rfd)


def _seccomp_program(m):
    """Classic BPF: wrong architecture → kill; x32 ABI or a denied syscall → EPERM; anything else → allow."""
    LD_ABS, JEQ, JGE, RET = 0x20, 0x15, 0x35, 0x06
    ERRNO_EPERM, ALLOW, KILL = 0x00050000 | 1, 0x7FFF0000, 0x80000000
    checks = ([(JGE, 0x40000000)] if m == "x86_64" else []) + [(JEQ, nr) for nr in sorted(SYSCALLS[m].values())]
    prog = [(LD_ABS, 0, 0, 4),                                  # seccomp_data.arch
            (JEQ, 0, len(checks) + 3, AUDIT_ARCH[m]),          # not ours → KILL (last)
            (LD_ABS, 0, 0, 0)]                                  # seccomp_data.nr
    for i, (op, k) in enumerate(checks):
        prog.append((op, len(checks) - i, 0, k))                # match → ERRNO (after ALLOW)
    prog += [(RET, 0, 0, ALLOW), (RET, 0, 0, ERRNO_EPERM), (RET, 0, 0, KILL)]
    return prog


def _seccomp(m):
    libc = _libc()
    raw = b"".join(struct.pack("HBBI", c, jt, jf, k) for c, jt, jf, k in _seccomp_program(m))
    fbuf = ctypes.create_string_buffer(raw, len(raw))
    fprog = struct.pack("HxxxxxxP", len(raw) // 8, ctypes.addressof(fbuf))
    pbuf = ctypes.create_string_buffer(fprog, len(fprog))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, pbuf, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "seccomp")


def user_tasks():
    """Processes and threads the user has now: RLIMIT_NPROC counts all of them, not just the sandbox's."""
    n, uid = 0, os.getuid()
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if os.stat(f"/proc/{d}").st_uid == uid:
                    n += len(os.listdir(f"/proc/{d}/task"))
            except OSError:
                pass
    return n


def _preexec(spec):
    abi, m, lim = landlock_abi(), machine(), spec["limits"]
    nproc = user_tasks() + lim["procs"]

    def pre():
        for r, v in ((resource.RLIMIT_CPU, lim["cpu"]), (resource.RLIMIT_DATA, lim["mem_mb"] << 20),
                     (resource.RLIMIT_FSIZE, lim["fsize_mb"] << 20), (resource.RLIMIT_NOFILE, lim["nofile"]),
                     (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NPROC, nproc)):
            resource.setrlimit(r, (v, v))
        if _libc().prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "no_new_privs")
        _landlock(abi, spec["ro"], spec["rw"], DEV_RO + spec.get("ro_files", []), DEV_RW)
        _seccomp(m)
    return pre


def spec_for(work, skill_dir, read=(), extra_ro=(), limits=None, path_dirs=()):
    """The sandbox for one run. work: a fresh directory, the only place the script can write."""
    work = os.path.realpath(work)
    for sub in ("home", "tmp", "cache", "config"):
        os.makedirs(os.path.join(work, sub), exist_ok=True)
    ro_files, ro_dirs = [], []
    for p in read:
        rp = os.path.realpath(os.path.expanduser(p))
        (ro_dirs if os.path.isdir(rp) else ro_files).append(rp)
    path = ":".join(dict.fromkeys(list(path_dirs) + ["/usr/local/bin", "/usr/bin", "/bin"]))
    env = {"PATH": path, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb",
           "HOME": f"{work}/home", "TMPDIR": f"{work}/tmp", "XDG_CACHE_HOME": f"{work}/cache",
           "XDG_CONFIG_HOME": f"{work}/config", "PYTHONDONTWRITEBYTECODE": "1",
           "npm_config_cache": f"{work}/cache/npm"}
    return {"ro": DEFAULT_RO + [os.path.realpath(skill_dir)] + [os.path.realpath(x) for x in extra_ro] + ro_dirs,
            "rw": [work], "ro_files": ro_files, "env": env, "cwd": work,
            "limits": dict(DEFAULT_LIMITS, **(limits or {}))}


def run(argv, spec, stdin=None, capture=False):
    """Run argv in the sandbox. Returns (returncode, timed_out, stdout, stderr); output is None unless captured."""
    out = subprocess.PIPE if capture else None
    try:
        p = subprocess.Popen(argv, cwd=spec["cwd"], env=spec["env"], preexec_fn=_preexec(spec),
                             start_new_session=True, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                             stdout=out, stderr=out, close_fds=True)
    except subprocess.SubprocessError as e:
        raise RuntimeError(f"the sandbox could not be applied ({e})") from None
    except OSError as e:
        raise RuntimeError(f"could not start {argv[0]} in the sandbox ({e.strerror})") from None
    timed_out = False
    try:
        so, se = p.communicate(timeout=spec["limits"]["wall"])
    except subprocess.TimeoutExpired:
        timed_out = True
        so = se = None
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)   # whatever the script left running in its session
        except OSError:
            pass
    if timed_out:
        so, se = p.communicate()
    return p.returncode, timed_out, so, se


PROBE = r"""
import os, socket, sys
bad = []
def must_fail(name, fn):
    try:
        fn()
        bad.append(name)
    except OSError:
        pass
secret, outside = sys.argv[1], sys.argv[2]
must_fail("files: read outside", lambda: open(secret).read())
must_fail("files: write outside", lambda: open(outside, "w").write("x"))
must_fail("network: inet socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
must_fail("network: unix socket", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
must_fail("files: /proc of another process", lambda: open("/proc/1/environ", "rb").read(1))
open("ok", "w").write("ok")
if set(os.environ) - {"PATH", "LANG", "LC_ALL", "TERM", "HOME", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
                      "PYTHONDONTWRITEBYTECODE", "npm_config_cache"}:
    bad.append("environment: extra variables")
print("\n".join(bad))
"""


def selftest(spec, state_dir):
    """Run a probe in exactly this sandbox; returns the controls that did not hold ([] = all held)."""
    probe_dir = os.path.join(state_dir, "runs", ".probe")
    os.makedirs(probe_dir, exist_ok=True)
    secret = os.path.join(probe_dir, "secret")
    with open(secret, "w") as fh:
        fh.write("not for the sandbox\n")
    outside = os.path.join(probe_dir, "written-from-inside")
    if os.path.exists(outside):
        os.remove(outside)
    pspec = dict(spec, limits=dict(spec["limits"], wall=30), ro=spec["ro"] + toolchain_dirs(sys.executable))
    try:
        rc, timed_out, so, se = run([sys.executable, "-I", "-c", PROBE, secret, outside], pspec, capture=True)
    except RuntimeError as e:
        return [str(e)]
    held = [x for x in (so or b"").decode("utf-8", "replace").splitlines() if x.strip()]
    if rc != 0 or timed_out:
        held.append(f"probe failed to run (exit {rc}): " + (se or b"").decode("utf-8", "replace").strip()[-300:])
    if os.path.exists(outside):
        held.append("files: write outside (file appeared)")
    if not os.path.exists(os.path.join(spec["cwd"], "ok")):
        held.append("files: the work dir is not writable")
    else:
        os.remove(os.path.join(spec["cwd"], "ok"))
    return held


def interpreter_for(script, first_line):
    """argv prefix for a script: its shebang, else by extension; None if airlock can't tell."""
    if first_line.startswith("#!"):
        parts = first_line[2:].strip().split()
        if not parts:
            return None
        if os.path.basename(parts[0]) == "env":
            rest = [x for x in parts[1:] if not x.startswith("-")]
            return rest[:1] or None
        return parts[:2] if len(parts) > 1 else parts[:1]
    ext = os.path.splitext(script)[1].lower()
    return {".py": ["python3"], ".sh": ["bash"], ".bash": ["bash"], ".js": ["node"], ".cjs": ["node"],
            ".mjs": ["node"], ".rb": ["ruby"], ".pl": ["perl"]}.get(ext)


def toolchain_dir(binary):
    """The directory tree an interpreter outside the system dirs needs read access to (its prefix)."""
    real = os.path.realpath(binary)
    if any(real == d or real.startswith(d + "/") for d in DEFAULT_RO):
        return None
    bindir = os.path.dirname(real)
    return os.path.dirname(bindir) if os.path.basename(bindir) == "bin" else bindir


def toolchain_dirs(binary):
    """Prefixes to make readable for an interpreter: where its path points and where the link resolves. A
    virtual environment's python3 is a link to the system one, but pyvenv.cfg and site-packages are in
    the environment's own folder."""
    out = []
    for path in (os.path.abspath(binary), os.path.realpath(binary)):
        bindir = os.path.dirname(path)
        if any(path == d or path.startswith(d + "/") for d in DEFAULT_RO):
            continue
        prefix = os.path.realpath(os.path.dirname(bindir) if os.path.basename(bindir) == "bin" else bindir)
        if prefix not in out:
            out.append(prefix)
    return out

