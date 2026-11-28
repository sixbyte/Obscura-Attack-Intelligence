"""Emulated POSIX-ish shell.

SECURITY: this module NEVER executes anything on the host.  There is no use of
subprocess, os.system, eval/exec, socket or the real filesystem.  Every
"command" is a pure Python function that reads/writes the session's in-memory
VFS and returns canned output.  Pattern matching uses plain substring search
(no attacker supplied regular expressions -> no ReDoS).  Work per input line
is bounded (number of commands, recursion depth, output size).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from .vfs import VFS, FSError, Node

MAX_DEPTH = 4
MAX_CMDS_PER_LINE = 256
MAX_OUTPUT = 64 * 1024
MAX_LINE = 16 * 1024

URL_RE = re.compile(r"(?i)\b(?:https?|ftp|tftp)://[^\s'\"<>`;|&)]{1,2048}")


class ExitShell(Exception):
    pass


class _Budget(Exception):
    pass


def enc(s: str) -> bytes:
    return s.encode("utf-8", "surrogateescape")


def dec(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


def to_terminal(s: str) -> str:
    """Make output safe to send: replace lone surrogates (raw binary)."""
    return enc(s).decode("utf-8", "replace")


@dataclass
class Result:
    out: str = ""
    err: str = ""
    rc: int = 0


@dataclass
class ShellCtx:
    username: str
    hostname: str
    vfs: VFS
    on_event: Callable[..., None]
    cwd: str = "/root"
    env: dict = field(default_factory=dict)
    history: list = field(default_factory=list)
    last_rc: int = 0
    dirty: set = field(default_factory=set)
    start: float = field(default_factory=time.time)

    @property
    def is_root(self) -> bool:
        return self.username == "root"

    @property
    def home(self) -> str:
        return "/root" if self.is_root else f"/home/{self.username}"

    def prompt(self) -> str:
        cwd = self.cwd
        if cwd == self.home:
            cwd = "~"
        elif cwd.startswith(self.home + "/"):
            cwd = "~" + cwd[len(self.home):]
        return f"{self.username}@{self.hostname}:{cwd}{'#' if self.is_root else '$'} "


# --------------------------------------------------------------------------
# Tokeniser / parser
# --------------------------------------------------------------------------
OPS = ["2>&1", "1>&2", ">&2", "&>>", "2>>", "&>", "2>", "1>>", "1>", ">>", "&&", "||", ";;", ">", "<", "|", ";", "&", "\n"]


def _escape_echo(s: str) -> str:
    """Interpret echo -e / printf style escapes. Bytes >= 0x80 become surrogates."""
    out = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        nxt = s[i + 1]
        simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "e": "\x1b", "v": "\v", "f": "\f"}
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:i + 4])
            if m:
                out.append(_byte(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif nxt == "0" or nxt in "1234567":
            m = re.match(r"[0-7]{1,3}", s[i + 1 + (nxt == "0"):i + 5])
            if m:
                out.append(_byte(int(m.group(0), 8) & 0xFF))
                i += 1 + (nxt == "0") + len(m.group(0))
            else:
                out.append("\x00")
                i += 2
        elif nxt == "c":
            break
        else:
            out.append("\\" + nxt)
            i += 2
    return "".join(out)


def _byte(v: int) -> str:
    return chr(v) if v < 0x80 else chr(0xDC00 + v)


class Shell:
    def __init__(self, ctx: ShellCtx) -> None:
        self.ctx = ctx
        self.cmd_count = 0
        self.depth = 0
        self.current = ""

    # ------------------------------------------------------------ tokenise
    def tokenize(self, line: str) -> list[tuple[str, str]]:
        toks: list[tuple[str, str]] = []
        i, n = 0, len(line)
        word: list[str] = []
        have_word = False

        def flush() -> None:
            nonlocal word, have_word
            if have_word:
                toks.append(("w", "".join(word)))
            word, have_word = [], False

        while i < n:
            c = line[i]
            if c in " \t":
                flush()
                i += 1
                continue
            if c == "#" and not have_word:
                break
            op = next((o for o in OPS if line.startswith(o, i)), None)
            if op:
                # "2>" only counts as operator at word start
                if op[0] in "12" and have_word:
                    word.append(c)
                    i += 1
                    continue
                flush()
                toks.append(("op", ";" if op == "\n" else op))
                i += len(op)
                continue
            have_word = True
            if c == "\\" and i + 1 < n:
                word.append(line[i + 1])
                i += 2
            elif c == "'":
                j = line.find("'", i + 1)
                j = n if j < 0 else j
                word.append(line[i + 1:j])
                i = j + 1
            elif c == '"':
                j = i + 1
                buf = []
                while j < n and line[j] != '"':
                    if line[j] == "\\" and j + 1 < n and line[j + 1] in '"\\$`':
                        buf.append(line[j + 1])
                        j += 2
                        continue
                    if line[j] in "$`":
                        val, j = self._expand_at(line, j)
                        buf.append(val)
                        continue
                    buf.append(line[j])
                    j += 1
                word.append("".join(buf))
                i = j + 1
            elif c in "$`":
                val, i = self._expand_at(line, i)
                word.append(val)
            else:
                word.append(c)
                i += 1
        flush()
        return toks

    def _expand_at(self, line: str, i: int) -> tuple[str, int]:
        n = len(line)
        if line[i] == "`":
            j = line.find("`", i + 1)
            j = n if j < 0 else j
            return self._subst(line[i + 1:j]), j + 1
        # line[i] == "$"
        if i + 1 >= n:
            return "$", i + 1
        nxt = line[i + 1]
        if nxt == "(":
            depth, j = 1, i + 2
            while j < n and depth:
                if line[j] == "(":
                    depth += 1
                elif line[j] == ")":
                    depth -= 1
                j += 1
            inner = line[i + 2:j - 1] if depth == 0 else line[i + 2:]
            if inner.startswith("("):  # $(( arithmetic )) -> not supported
                return "0", j
            return self._subst(inner), j
        if nxt == "{":
            j = line.find("}", i + 2)
            j = n if j < 0 else j
            name = line[i + 2:j].split(":")[0].split("#")[-1]
            return self.ctx.env.get(name, ""), j + 1
        if nxt == "?":
            return str(self.ctx.last_rc), i + 2
        if nxt == "$":
            return "1337", i + 2
        m = re.match(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]", line[i + 1:i + 128])
        if not m:
            return "$", i + 1
        return self.ctx.env.get(m.group(0), ""), i + 1 + len(m.group(0))

    def _subst(self, inner: str) -> str:
        res = self.run_line(inner, record=False)
        return res.out.rstrip("\n")

    # ------------------------------------------------------------- execute
    def run_line(self, line: str, stdin: str = "", record: bool = True) -> Result:
        line = line[:MAX_LINE]
        if self.depth >= MAX_DEPTH:
            return Result(err="bash: maximum nesting level exceeded\n", rc=1)
        if self.depth == 0:
            self.cmd_count = 0
        self.depth += 1
        try:
            toks = self.tokenize(line)
            return self._run_tokens(toks, stdin)
        except _Budget:
            return Result(err="bash: fork: retry: Resource temporarily unavailable\n", rc=254)
        finally:
            self.depth -= 1

    def _run_tokens(self, toks: list[tuple[str, str]], stdin: str) -> Result:
        total = Result()
        # split into (pipeline_tokens, connector)
        segments: list[tuple[list, str]] = []
        cur: list = []
        for t in toks:
            if t[0] == "op" and t[1] in (";", "&&", "||", "&", ";;"):
                segments.append((cur, t[1]))
                cur = []
            else:
                cur.append(t)
        segments.append((cur, ";"))
        prev_conn = ";"
        for seg, conn in segments:
            if not seg:
                prev_conn = conn
                continue
            if prev_conn == "&&" and self.ctx.last_rc != 0:
                prev_conn = conn
                continue
            if prev_conn == "||" and self.ctx.last_rc == 0:
                prev_conn = conn
                continue
            r = self._run_pipeline(seg, stdin)
            if self.depth == 1:  # top level: keep stdout/stderr in terminal order
                total.out += r.out + r.err
            else:
                total.out += r.out
                total.err += r.err
            total.rc = r.rc
            self.ctx.last_rc = r.rc
            if len(total.out) + len(total.err) > MAX_OUTPUT:
                total.out = total.out[:MAX_OUTPUT]
                break
            prev_conn = conn
        return total

    def _run_pipeline(self, toks: list, stdin: str) -> Result:
        cmds: list[list] = [[]]
        for t in toks:
            if t == ("op", "|"):
                cmds.append([])
            else:
                cmds[-1].append(t)
        data = stdin
        errs = ""
        r = Result()
        for c in cmds:
            r = self._run_simple(c, data)
            data = r.out
            errs += r.err
        return Result(out=data, err=errs, rc=r.rc)

    def _run_simple(self, toks: list, stdin: str) -> Result:
        self.cmd_count += 1
        if self.cmd_count > MAX_CMDS_PER_LINE * MAX_DEPTH:
            raise _Budget()
        argv: list[str] = []
        redirs: list[tuple[str, str]] = []
        i = 0
        while i < len(toks):
            kind, val = toks[i]
            if kind == "op" and val in ("2>&1", "1>&2", ">&2"):
                redirs.append((val, ""))
            elif kind == "op" and val in (">", ">>", "1>", "1>>", "2>", "2>>", "&>", "&>>", "<"):
                target = toks[i + 1][1] if i + 1 < len(toks) and toks[i + 1][0] == "w" else ""
                redirs.append((val, target))
                i += 1
            elif kind == "w":
                argv.append(val)
            i += 1

        # leading VAR=value assignments
        assigns = []
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            assigns.append(argv.pop(0))
        if not argv:
            for a in assigns:
                k, _, v = a.partition("=")
                self.ctx.env[k] = v[:4096]
            return Result()

        for op, target in redirs:
            if op == "<" and target:
                p = self._path(target)
                node = self.ctx.vfs.get(p)
                if node is None or node.kind != "f":
                    return Result(err=f"bash: {target}: No such file or directory\n", rc=1)
                stdin = dec(node.data)

        r = self.dispatch(argv, stdin)

        for op, target in redirs:
            if op == "2>&1":
                r.out += r.err
                r.err = ""
            elif op in ("1>&2", ">&2"):
                r.err += r.out
                r.out = ""
        for op, target in redirs:
            if op in ("2>", "2>>"):
                if target != "/dev/null":
                    self._write_file(target, r.err, op == "2>>")
                r.err = ""
            elif op in (">", ">>", "1>", "1>>", "&>", "&>>"):
                data = r.out + (r.err if op.startswith("&") else "")
                err = self._write_file(target, data, op.endswith(">>"))
                r.out = ""
                if op.startswith("&"):
                    r.err = ""
                if err:
                    r.err += err
                    r.rc = 1
        return r

    # ----------------------------------------------------------- helpers
    def _path(self, p: str) -> str:
        return VFS.norm(self.ctx.cwd, p, self.ctx.home)

    def _write_file(self, target: str, data: str, append: bool) -> str:
        if not target:
            return "bash: syntax error near unexpected token `newline'\n"
        p = self._path(target)
        try:
            self.ctx.vfs.write(p, enc(data), append=append, owner=self.ctx.username)
        except FSError as e:
            return f"bash: {target}: {e}\n"
        if p != "/dev/null":
            self.ctx.dirty.add(p)
        return ""

    def dispatch(self, argv: list[str], stdin: str) -> Result:
        name = argv[0]
        base = posixpath.basename(name)
        if "/" in name and base not in ("busybox",):
            node = self.ctx.vfs.get(self._path(name))
            if node is not None and node.kind == "f" and base not in COMMANDS:
                return self._exec_file(name, argv, stdin)
            if node is None and base not in COMMANDS:
                return Result(err=f"bash: {name}: No such file or directory\n", rc=127)
        fn = COMMANDS.get(base)
        self.current = base
        if fn is None:
            self.ctx.on_event("unknown_command", command=name)
            return Result(err=f"{name}: command not found\n", rc=127)
        try:
            return fn(self, argv[1:], stdin)
        except ExitShell:
            raise
        except _Budget:
            raise
        except Exception:  # an emulation bug must never kill the session
            return Result(err=f"{base}: error while loading shared libraries\n", rc=1)

    def _exec_file(self, name: str, argv: list[str], stdin: str) -> Result:
        p = self._path(name)
        node = self.ctx.vfs.get(p)
        assert node is not None
        digest = hashlib.sha256(node.data).hexdigest()
        self.ctx.on_event("exec_attempt", path=p, argv=argv, sha256=digest, size=len(node.data))
        if p in self.ctx.dirty:
            self.ctx.on_event("payload", path=p, data=node.data, reason="exec")
        if not node.mode & 0o111:
            return Result(err=f"bash: {name}: Permission denied\n", rc=126)
        if node.data.startswith(b"\x7fELF"):
            return Result(err=f"bash: {name}: cannot execute binary file: Exec format error\n", rc=126)
        text = dec(node.data[:MAX_LINE * 4])
        return self.run_line(text.replace("\r\n", "\n"), stdin)


# --------------------------------------------------------------------------
# Command implementations
# --------------------------------------------------------------------------
COMMANDS: dict[str, Callable[[Shell, list, str], Result]] = {}


def cmd(*names: str):
    def deco(fn):
        for n in names:
            COMMANDS[n] = fn
        return fn
    return deco


def _flags(args: list[str]) -> tuple[set, list]:
    flags, rest = set(), []
    for a in args:
        if a.startswith("--"):
            flags.add(a)
        elif a.startswith("-") and len(a) > 1:
            flags.update(a[1:])
        else:
            rest.append(a)
    return flags, rest


def _mode_str(n: Node) -> str:
    t = {"d": "d", "f": "-", "l": "l"}[n.kind]
    m = n.mode
    s = ""
    for shift in (6, 3, 0):
        b = (m >> shift) & 7
        s += ("r" if b & 4 else "-") + ("w" if b & 2 else "-") + ("x" if b & 1 else "-")
    if m & 0o1000:
        s = s[:-1] + ("t" if m & 1 else "T")
    return t + s


@cmd("ls", "dir", "ll")
def c_ls(sh: Shell, args, stdin):
    flags, paths = _flags(args)
    long_ = "l" in flags
    all_ = "a" in flags or "A" in flags
    paths = paths or ["."]
    out, err, rc = [], [], 0
    for p in paths:
        full = sh._path(p)
        node = sh.ctx.vfs.get(full)
        if node is None:
            err.append(f"ls: cannot access '{p}': No such file or directory\n")
            rc = 2
            continue
        if node.kind == "d":
            names = sh.ctx.vfs.listdir(full)
            if not all_:
                names = [x for x in names if not x.startswith(".")]
            elif "a" in flags:
                names = [".", ".."] + names
            if len(paths) > 1:
                out.append(f"{p}:\n")
            if long_:
                out.append(f"total {max(4, len(names) * 4)}\n")
                for nm in names:
                    child = sh.ctx.vfs.get(full if nm in (".", "..") else posixpath.join(full, nm)) or node
                    size = len(child.data) if child.kind == "f" else 4096
                    out.append(f"{_mode_str(child)} 1 {child.owner:<5} {child.owner:<5} {size:>6} {child.mtime} {nm}\n")
            elif names:
                out.append("  ".join(names) + "\n")
        else:
            if long_:
                out.append(f"{_mode_str(node)} 1 {node.owner} {node.owner} {len(node.data)} {node.mtime} {p}\n")
            else:
                out.append(p + "\n")
    return Result("".join(out), "".join(err), rc)


@cmd("cd")
def c_cd(sh: Shell, args, stdin):
    target = args[0] if args else sh.ctx.home
    if target == "-":
        target = sh.ctx.env.get("OLDPWD", sh.ctx.cwd)
    p = sh._path(target)
    if not sh.ctx.vfs.isdir(p):
        return Result(err=f"bash: cd: {target}: No such file or directory\n", rc=1)
    sh.ctx.env["OLDPWD"] = sh.ctx.cwd
    sh.ctx.cwd = p
    sh.ctx.env["PWD"] = p
    return Result()


@cmd("pwd")
def c_pwd(sh, args, stdin):
    return Result(sh.ctx.cwd + "\n")


@cmd("cat", "more", "less", "strings")
def c_cat(sh: Shell, args, stdin):
    _, files = _flags(args)
    if not files:
        return Result(stdin)
    out, err, rc = [], [], 0
    for f in files:
        if f == "-":
            out.append(stdin)
            continue
        node = sh.ctx.vfs.get(sh._path(f))
        if node is None:
            err.append(f"cat: {f}: No such file or directory\n")
            rc = 1
        elif node.kind == "d":
            err.append(f"cat: {f}: Is a directory\n")
            rc = 1
        elif f.endswith("shadow") and not sh.ctx.is_root:
            err.append(f"cat: {f}: Permission denied\n")
            rc = 1
        else:
            out.append(dec(node.data))
    return Result("".join(out)[:MAX_OUTPUT], "".join(err), rc)


@cmd("echo")
def c_echo(sh, args, stdin):
    newline, escapes = True, False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        if "n" in args[0]:
            newline = False
        if "e" in args[0]:
            escapes = True
        args = args[1:]
    s = " ".join(args)
    if escapes:
        s = _escape_echo(s)
    return Result(s + ("\n" if newline else ""))


@cmd("printf")
def c_printf(sh, args, stdin):
    if not args:
        return Result(err="printf: usage: printf [-v var] format [arguments]\n", rc=2)
    fmt, rest = args[0], list(args[1:])
    out = []
    i = 0
    while i < len(fmt):
        if fmt[i] == "%" and i + 1 < len(fmt):
            spec = fmt[i + 1]
            if spec == "%":
                out.append("%")
            elif spec in "sdbcx":
                out.append(rest.pop(0) if rest else "")
            else:
                out.append("%" + spec)
            i += 2
        else:
            out.append(fmt[i])
            i += 1
    return Result(_escape_echo("".join(out)))


@cmd("whoami")
def c_whoami(sh, args, stdin):
    return Result(sh.ctx.username + "\n")


@cmd("id")
def c_id(sh, args, stdin):
    if sh.ctx.is_root:
        return Result("uid=0(root) gid=0(root) groups=0(root)\n")
    u = sh.ctx.username
    return Result(f"uid=1000({u}) gid=1000({u}) groups=1000({u}),4(adm),27(sudo)\n")


@cmd("hostname")
def c_hostname(sh, args, stdin):
    return Result(sh.ctx.hostname + "\n")


@cmd("uname")
def c_uname(sh, args, stdin):
    flags, _ = _flags(args)
    vals = {
        "s": "Linux", "n": sh.ctx.hostname, "r": "5.15.0-91-generic",
        "v": "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "m": "x86_64",
        "p": "x86_64", "i": "x86_64", "o": "GNU/Linux",
    }
    if not flags:
        return Result("Linux\n")
    if "a" in flags or "--all" in flags:
        order = "snrvmpio"
    else:
        order = "".join(k for k in "snrvmpio" if k in flags)
    return Result(" ".join(vals[k] for k in order) + "\n")


@cmd("uptime")
def c_uptime(sh, args, stdin):
    return Result(f" {time.strftime('%H:%M:%S', time.gmtime())} up 45 days,  6:54,  1 user,  load average: 0.08, 0.03, 0.01\n")


@cmd("w")
def c_w(sh, args, stdin):
    return Result(
        f" {time.strftime('%H:%M:%S', time.gmtime())} up 45 days,  6:54,  1 user,  load average: 0.08, 0.03, 0.01\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        f"{sh.ctx.username:<8} pts/0    -                {time.strftime('%H:%M', time.gmtime())}    0.00s  0.01s  0.00s w\n"
    )


@cmd("who", "users")
def c_who(sh, args, stdin):
    return Result(f"{sh.ctx.username}     pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime())}\n")


@cmd("last", "lastlog")
def c_last(sh, args, stdin):
    return Result("root     pts/0        10.0.2.2         Mon Nov 24 09:12 - 09:40  (00:28)\n\nwtmp begins Sat Nov  1 00:00:01 2025\n")


@cmd("date")
def c_date(sh, args, stdin):
    return Result(time.strftime("%a %b %d %H:%M:%S UTC %Y", time.gmtime()) + "\n")


PS_OUT = """USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1 167744 11532 ?        Ss   Oct14   1:12 /sbin/init
root           2  0.0  0.0      0     0 ?        S    Oct14   0:00 [kthreadd]
root         412  0.0  0.2  47544 17232 ?        S<s  Oct14   0:21 /lib/systemd/systemd-journald
root         688  0.0  0.0   6896  2944 ?        Ss   Oct14   0:03 /usr/sbin/cron -f
syslog       701  0.0  0.0 222404  5600 ?        Ssl  Oct14   0:09 /usr/sbin/rsyslogd -n -iNONE
root         812  0.0  0.0  15432  9216 ?        Ss   Oct14   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
mysql        901  0.2  4.8 1795876 395328 ?      Ssl  Oct14 132:44 /usr/sbin/mysqld
root         955  0.0  0.2 207032 20220 ?        Ss   Oct14   1:03 /usr/sbin/apache2 -k start
www-data     960  0.0  0.1 1999248 11800 ?       Sl   Oct14   0:00 /usr/sbin/apache2 -k start
root        1337  0.0  0.0  17176 10900 ?        Ss   07:00   0:00 sshd: root@pts/0
root        1341  0.0  0.0   8960  5560 pts/0    Ss   07:00   0:00 -bash
root        1402  0.0  0.0  10072  3504 pts/0    R+   07:01   0:00 ps aux
"""


@cmd("ps")
def c_ps(sh, args, stdin):
    if not args:
        return Result("    PID TTY          TIME CMD\n   1341 pts/0    00:00:00 bash\n   1402 pts/0    00:00:00 ps\n")
    return Result(PS_OUT)


@cmd("top", "htop")
def c_top(sh, args, stdin):
    return Result(
        "top - 07:01:12 up 45 days,  6:54,  1 user,  load average: 0.08, 0.03, 0.01\n"
        "Tasks: 112 total,   1 running, 111 sleeping,   0 stopped,   0 zombie\n"
        "%Cpu(s):  0.7 us,  0.3 sy,  0.0 ni, 98.9 id,  0.0 wa,  0.0 hi,  0.1 si,  0.0 st\n"
        "MiB Mem :   7957.5 total,    890.9 free,   1467.6 used,   5599.0 buff/cache\n"
        "MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.   5735.5 avail Mem\n\n" + PS_OUT
    )


@cmd("free")
def c_free(sh, args, stdin):
    if "-m" in args or "-h" in args:
        return Result(
            "               total        used        free      shared  buff/cache   available\n"
            "Mem:            7957        1467         890          12        5599        5735\n"
            "Swap:           2047           0        2047\n"
        )
    return Result(
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:         8148508     1502832      912344       12644     5733332     5873120\n"
        "Swap:        2097148           0     2097148\n"
    )


@cmd("df")
def c_df(sh, args, stdin):
    return Result(
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "tmpfs           796M  1.1M  795M   1% /run\n"
        "/dev/sda1        79G   18G   58G  24% /\n"
        "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
        "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n"
    )


@cmd("nproc")
def c_nproc(sh, args, stdin):
    return Result("4\n")


@cmd("lscpu")
def c_lscpu(sh, args, stdin):
    return Result(
        "Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n"
        "CPU(s):                  4\nVendor ID:               GenuineIntel\n"
        "  Model name:            Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz\n"
        "    Thread(s) per core:  1\n    Core(s) per socket:  4\nHypervisor vendor:       KVM\n"
    )


@cmd("ifconfig")
def c_ifconfig(sh, args, stdin):
    return Result(
        "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
        "        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)\n"
        "        RX packets 18273641  bytes 4718273641 (4.7 GB)\n"
        "        TX packets 9128371  bytes 1827364512 (1.8 GB)\n\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\n\n"
    )


@cmd("ip")
def c_ip(sh, args, stdin):
    if args and args[0].startswith("r"):
        return Result("default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100\n10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15\n")
    return Result(
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
        "    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n"
        "    inet 10.0.2.15/24 metric 100 brd 10.0.2.255 scope global dynamic eth0\n"
    )


@cmd("netstat", "ss")
def c_netstat(sh, args, stdin):
    return Result(
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
        "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN\n"
        "tcp6       0      0 :::80                   :::*                    LISTEN\n"
        "tcp6       0      0 :::443                  :::*                    LISTEN\n"
    )


@cmd("env", "printenv")
def c_env(sh, args, stdin):
    # "env VAR=x cmd ..." -> run cmd
    rest = list(args)
    while rest and "=" in rest[0] and not rest[0].startswith("-"):
        rest.pop(0)
    if rest:
        return sh.dispatch(rest, stdin)
    return Result("".join(f"{k}={v}\n" for k, v in sh.ctx.env.items()))


@cmd("export", "set", "declare", "typeset", "readonly", "local")
def c_export(sh, args, stdin):
    for a in args:
        if "=" in a and not a.startswith("-"):
            k, _, v = a.partition("=")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                sh.ctx.env[k] = v[:4096]
    if not args:
        return Result("".join(f"declare -x {k}=\"{v}\"\n" for k, v in sh.ctx.env.items()))
    return Result()


@cmd("unset")
def c_unset(sh, args, stdin):
    for a in args:
        sh.ctx.env.pop(a, None)
    return Result()


@cmd("history")
def c_history(sh, args, stdin):
    if "-c" in args:
        sh.ctx.history.clear()
        return Result()
    return Result("".join(f"{i + 1:>5}  {h}\n" for i, h in enumerate(sh.ctx.history[-500:])))


@cmd("clear", "reset")
def c_clear(sh, args, stdin):
    return Result("\x1b[H\x1b[2J")


@cmd("exit", "logout", "quit")
def c_exit(sh, args, stdin):
    raise ExitShell()


@cmd("true", ":", "test", "[", "[[", "ulimit", "kill", "pkill", "killall", "chattr", "ln", "sync",
     "iptables", "ufw", "setenforce", "renice", "disown", "wait", "trap", "alias", "source", ".",
     "chown", "chgrp", "umask", "shopt", "stty", "tput", "sleep", "usleep", "mesg", "unalias", "hash", "ldconfig", "swapoff")
def c_true(sh, args, stdin):
    return Result()


@cmd("false")
def c_false(sh, args, stdin):
    return Result(rc=1)


@cmd("touch")
def c_touch(sh, args, stdin):
    _, files = _flags(args)
    for f in files:
        p = sh._path(f)
        if sh.ctx.vfs.get(p) is None:
            err = sh._write_file(f, "", False)
            if err:
                return Result(err=err.replace("bash", "touch"), rc=1)
    return Result()


@cmd("mkdir")
def c_mkdir(sh, args, stdin):
    flags, dirs = _flags(args)
    for d in dirs:
        try:
            sh.ctx.vfs.mkdir(sh._path(d), parents="p" in flags)
        except FSError as e:
            return Result(err=f"mkdir: cannot create directory '{d}': {e}\n", rc=1)
    return Result()


@cmd("rm", "rmdir", "unlink", "shred")
def c_rm(sh, args, stdin):
    flags, files = _flags(args)
    rec = "r" in flags or "R" in flags
    for f in files:
        p = sh._path(f)
        try:
            sh.ctx.vfs.remove(p, recursive=rec)
            sh.ctx.dirty.discard(p)
        except FSError as e:
            if "f" not in flags:
                return Result(err=f"rm: cannot remove '{f}': {e}\n", rc=1)
    return Result()


@cmd("cp")
def c_cp(sh, args, stdin):
    _, paths = _flags(args)
    if len(paths) < 2:
        return Result(err="cp: missing file operand\n", rc=1)
    for src in paths[:-1]:
        try:
            sh.ctx.vfs.copy(sh._path(src), sh._path(paths[-1]))
            sh.ctx.dirty.add(sh._path(paths[-1]))
        except FSError as e:
            return Result(err=f"cp: cannot stat '{src}': {e}\n", rc=1)
    return Result()


@cmd("mv")
def c_mv(sh, args, stdin):
    _, paths = _flags(args)
    if len(paths) < 2:
        return Result(err="mv: missing file operand\n", rc=1)
    src, dst = sh._path(paths[0]), sh._path(paths[1])
    try:
        sh.ctx.vfs.copy(src, dst)
        sh.ctx.vfs.remove(src)
        sh.ctx.dirty.discard(src)
        sh.ctx.dirty.add(dst if not sh.ctx.vfs.isdir(dst) else posixpath.join(dst, posixpath.basename(src)))
    except FSError as e:
        return Result(err=f"mv: cannot stat '{paths[0]}': {e}\n", rc=1)
    return Result()


@cmd("chmod")
def c_chmod(sh, args, stdin):
    rest = [a for a in args if not a.startswith("-") or re.fullmatch(r"-[rwxXst]+", a)]
    if len(rest) < 2:
        return Result(err="chmod: missing operand\n", rc=1)
    mode_s, files = rest[0], rest[1:]
    for f in files:
        p = sh._path(f)
        node = sh.ctx.vfs.get(p)
        if node is None:
            return Result(err=f"chmod: cannot access '{f}': No such file or directory\n", rc=1)
        if re.fullmatch(r"[0-7]{3,4}", mode_s):
            mode = int(mode_s, 8)
        elif "+x" in mode_s or "+rwx" in mode_s or "777" in mode_s:
            mode = node.mode | 0o111
        elif "-x" in mode_s:
            mode = node.mode & ~0o111
        else:
            mode = node.mode
        sh.ctx.vfs.chmod(p, mode)
        if mode & 0o111 and p in sh.ctx.dirty:
            sh.ctx.on_event("payload", path=p, data=node.data, reason="chmod")
    return Result()


def _read_inputs(sh: Shell, files: list[str], stdin: str, name: str) -> tuple[str, str]:
    if not files:
        return stdin, ""
    out, err = [], []
    for f in files:
        node = sh.ctx.vfs.get(sh._path(f))
        if node is None or node.kind != "f":
            err.append(f"{name}: {f}: No such file or directory\n")
        else:
            out.append(dec(node.data))
    return "".join(out), "".join(err)


@cmd("grep", "egrep", "fgrep")
def c_grep(sh, args, stdin):
    flags = set()
    rest = []
    it = iter(args)
    for a in it:
        if a in ("-e",):
            rest.insert(0, next(it, ""))
        elif a.startswith("-") and len(a) > 1 and not rest:
            flags.update(a[1:])
        else:
            rest.append(a)
    if not rest:
        return Result(err="Usage: grep [OPTION]... PATTERNS [FILE]...\n", rc=2)
    pat, files = rest[0], rest[1:]
    text, err = _read_inputs(sh, files, stdin, "grep")
    ic = "i" in flags
    needle = pat.lower() if ic else pat
    # plain substring match on purpose (no regex => no ReDoS); support a|b
    alts = needle.replace("\\|", "|").split("|") if ("E" in flags or "\\|" in needle) else [needle]
    lines = []
    for ln in text.splitlines():
        hay = ln.lower() if ic else ln
        hit = any(a in hay for a in alts)
        if hit != ("v" in flags):
            lines.append(ln)
    if "c" in flags:
        return Result(f"{len(lines)}\n", err, 0 if lines else 1)
    if "q" in flags:
        return Result("", err, 0 if lines else 1)
    return Result("".join(l + "\n" for l in lines), err, 0 if lines else 1)


@cmd("head")
def c_head(sh, args, stdin):
    n, files = 10, []
    it = iter(args)
    for a in it:
        if a == "-n" or a == "-c":
            v = next(it, "10")
            n = int(v) if v.lstrip("-").isdigit() else 10
        elif re.fullmatch(r"-n?\d+", a):
            n = int(a.lstrip("-n"))
        elif not a.startswith("-"):
            files.append(a)
    text, err = _read_inputs(sh, files, stdin, "head")
    return Result("".join(l + "\n" for l in text.splitlines()[:max(0, n)]), err)


@cmd("tail")
def c_tail(sh, args, stdin):
    n, files = 10, []
    it = iter(args)
    for a in it:
        if a == "-n":
            v = next(it, "10")
            n = int(v) if v.isdigit() else 10
        elif re.fullmatch(r"-n?\d+", a):
            n = int(a.lstrip("-n"))
        elif not a.startswith("-"):
            files.append(a)
    text, err = _read_inputs(sh, files, stdin, "tail")
    lines = text.splitlines()
    return Result("".join(l + "\n" for l in (lines[-n:] if n else [])), err)


@cmd("wc")
def c_wc(sh, args, stdin):
    flags, files = _flags(args)
    text, err = _read_inputs(sh, files, stdin, "wc")
    nl, nw, nc = text.count("\n"), len(text.split()), len(enc(text))
    if "l" in flags:
        return Result(f"{nl}\n", err)
    if "w" in flags:
        return Result(f"{nw}\n", err)
    if "c" in flags:
        return Result(f"{nc}\n", err)
    return Result(f"{nl:>7} {nw:>7} {nc:>7}\n", err)


@cmd("sort")
def c_sort(sh, args, stdin):
    flags, files = _flags(args)
    text, err = _read_inputs(sh, files, stdin, "sort")
    lines = sorted(text.splitlines(), reverse="r" in flags)
    return Result("".join(l + "\n" for l in lines), err)


@cmd("uniq")
def c_uniq(sh, args, stdin):
    out, prev = [], None
    for l in stdin.splitlines():
        if l != prev:
            out.append(l + "\n")
        prev = l
    return Result("".join(out))


@cmd("awk", "gawk", "mawk")
def c_awk(sh, args, stdin):
    prog = next((a for a in args if not a.startswith("-")), "")
    m = re.fullmatch(r"\s*\{\s*print\s+((?:\$\d+\s*,?\s*)+)\}\s*", prog)
    files = [a for a in args if a != prog and not a.startswith("-")]
    text, err = _read_inputs(sh, files, stdin, "awk")
    if not m:
        return Result(text, err)
    idx = [int(x) for x in re.findall(r"\$(\d+)", m.group(1))]
    out = []
    for ln in text.splitlines():
        parts = ln.split()
        out.append(" ".join((ln if i == 0 else (parts[i - 1] if i - 1 < len(parts) else "")) for i in idx) + "\n")
    return Result("".join(out), err)


@cmd("cut")
def c_cut(sh, args, stdin):
    delim, fields, files = "\t", [], []
    it = iter(args)
    for a in it:
        if a.startswith("-d"):
            delim = a[2:] or next(it, "\t")
        elif a.startswith("-f"):
            spec = a[2:] or next(it, "1")
            fields = [int(x) for x in re.findall(r"\d+", spec)][:20]
        elif not a.startswith("-"):
            files.append(a)
    text, err = _read_inputs(sh, files, stdin, "cut")
    out = []
    for ln in text.splitlines():
        parts = ln.split(delim[:1] or "\t")
        out.append(delim[:1].join(parts[f - 1] for f in fields if 0 < f <= len(parts)) + "\n")
    return Result("".join(out), err)


@cmd("sed", "tr", "xargs", "tee", "nl", "rev", "column")
def c_passthrough(sh, args, stdin):
    return Result(stdin)


@cmd("base64")
def c_base64(sh, args, stdin):
    flags, files = _flags(args)
    text, err = _read_inputs(sh, files, stdin, "base64")
    if "d" in flags or "--decode" in flags:
        try:
            raw = base64.b64decode("".join(text.split()) + "===", validate=False)
        except (binascii.Error, ValueError):
            return Result(err="base64: invalid input\n", rc=1)
        decoded = dec(raw)
        sh.ctx.on_event("decoded", kind="base64", data=raw)
        return Result(decoded)
    b = base64.b64encode(enc(text)).decode()
    return Result("\n".join(b[i:i + 76] for i in range(0, len(b), 76)) + "\n")


@cmd("md5sum", "sha256sum", "sha1sum")
def c_hashsum(sh, args, stdin):
    algo = {"md5sum": "md5", "sha1sum": "sha1"}.get(sh.current, "sha256")
    out = []
    for f in (args or ["-"]):
        t = stdin if f == "-" else _read_inputs(sh, [f], "", algo)[0]
        out.append(f"{hashlib.new(algo, enc(t), usedforsecurity=False).hexdigest()}  {f}\n")
    return Result("".join(out))


@cmd("which", "type", "command", "whereis")
def c_which(sh, args, stdin):
    names = [a for a in args if not a.startswith("-")]
    out, rc = [], 0
    for n in names:
        if n in COMMANDS:
            out.append(f"/usr/bin/{n}\n")
        else:
            rc = 1
    return Result("".join(out), rc=rc)


@cmd("sudo", "nohup", "time", "nice", "timeout", "exec", "builtin", "setsid", "stdbuf", "doas", "ionice", "chroot", "eval")
def c_wrapper(sh, args, stdin):
    rest = list(args)
    while rest and rest[0].startswith("-"):
        rest.pop(0)
    if rest and rest[0].replace(".", "").isdigit():  # timeout 10 cmd
        rest.pop(0)
    if not rest:
        return Result()
    return sh.run_line(" ".join(_requote(a) for a in rest), stdin)


def _requote(a: str) -> str:
    return "'" + a.replace("'", "'\\''") + "'" if re.search(r"[^\w@%+=:,./-]", a) else a


@cmd("su")
def c_su(sh, args, stdin):
    if "-c" in args:
        i = args.index("-c")
        if i + 1 < len(args):
            return sh.run_line(args[i + 1], stdin)
    return Result()


@cmd("sh", "bash", "dash", "zsh", "ash", "ksh", "busybox_sh")
def c_sh(sh, args, stdin):
    if "-c" in args:
        i = args.index("-c")
        script = args[i + 1] if i + 1 < len(args) else ""
        sh.ctx.on_event("script", source="-c", data=enc(script))
        return sh.run_line(script, stdin)
    files = [a for a in args if not a.startswith("-")]
    if files:
        p = sh._path(files[0])
        node = sh.ctx.vfs.get(p)
        if node is None:
            return Result(err=f"bash: {files[0]}: No such file or directory\n", rc=127)
        sh.ctx.on_event("exec_attempt", path=p, argv=args, sha256=hashlib.sha256(node.data).hexdigest(), size=len(node.data))
        if p in sh.ctx.dirty:
            sh.ctx.on_event("payload", path=p, data=node.data, reason="exec")
        if node.data.startswith(b"\x7fELF"):
            return Result(err=f"{files[0]}: {files[0]}: cannot execute binary file\n", rc=126)
        return sh.run_line(dec(node.data[:MAX_LINE * 4]), stdin)
    if stdin:
        sh.ctx.on_event("script", source="stdin", data=enc(stdin))
        return sh.run_line(stdin)
    return Result()


@cmd("busybox")
def c_busybox(sh, args, stdin):
    if not args:
        return Result("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
                      "Usage: busybox [function [arguments]...]\n")
    if args[0] in COMMANDS:
        return sh.dispatch(args, stdin)
    return Result(err=f"{args[0]}: applet not found\n", rc=127)


def _hosts_from_args(args: list[str]) -> list[str]:
    hosts = []
    for a in args:
        if a.startswith("-"):
            continue
        m = re.match(r"^(?:[a-z]+://)?(?:[^@/\s]+@)?([A-Za-z0-9.\-\[\]:]+?)(?::\d+)?(?:/|$)", a)
        if m and ("." in m.group(1) or ":" in m.group(1)):
            hosts.append(m.group(1))
    return hosts


def _net_event(sh: Shell, tool: str, args: list[str]) -> list[str]:
    joined = " ".join(args)
    urls = URL_RE.findall(joined)
    hosts = _hosts_from_args(args)
    sh.ctx.on_event("network_attempt", tool=tool, argv=args, urls=urls, hosts=hosts)
    return urls or hosts


@cmd("wget")
def c_wget(sh, args, stdin):
    targets = _net_event(sh, "wget", args)
    if not targets:
        return Result(err="wget: missing URL\nUsage: wget [OPTION]... [URL]...\n", rc=1)
    out = []
    for t in targets:
        host = (_hosts_from_args([t]) or [t])[0]
        out.append(f"--{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}--  {t}\n"
                   f"Resolving {host} ({host})... failed: Temporary failure in name resolution.\n"
                   f"wget: unable to resolve host address '{host}'\n")
    return Result(err="".join(out), rc=4)


@cmd("curl")
def c_curl(sh, args, stdin):
    targets = _net_event(sh, "curl", args)
    if not targets:
        return Result(err="curl: try 'curl --help' or 'curl --manual' for more information\n", rc=2)
    host = (_hosts_from_args([targets[0]]) or [targets[0]])[0]
    return Result(err=f"curl: (6) Could not resolve host: {host}\n", rc=6)


@cmd("tftp", "ftp", "ftpget", "lftp", "nc", "ncat", "netcat", "telnet", "socat", "rsync", "scp", "sftp")
def c_netgeneric(sh, args, stdin):
    targets = _net_event(sh, "net", args)
    host = targets[0] if targets else "host"
    return Result(err=f"{host}: Temporary failure in name resolution\n", rc=1)


@cmd("ssh")
def c_ssh(sh, args, stdin):
    _net_event(sh, "ssh", args)
    return Result(err="ssh: connect to host port 22: Network is unreachable\n", rc=255)


@cmd("ping", "ping6", "traceroute", "nslookup", "dig", "host")
def c_ping(sh, args, stdin):
    targets = _net_event(sh, "ping", args)
    t = targets[0] if targets else ""
    return Result(err=f"ping: {t}: Temporary failure in name resolution\n", rc=2)


@cmd("apt", "apt-get", "yum", "dnf", "apk", "pip", "pip3", "snap")
def c_pkg(sh, args, stdin):
    if not sh.ctx.is_root:
        return Result(err="E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n", rc=100)
    if args and args[0] in ("install", "update", "upgrade"):
        sh.ctx.on_event("package_install", argv=args)
        return Result("Reading package lists... Done\n",
                      "W: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/jammy/InRelease  Temporary failure resolving 'archive.ubuntu.com'\n"
                      "E: Unable to locate package " + (args[-1] if len(args) > 1 else "") + "\n", 100)
    return Result()


@cmd("python", "python3", "perl", "php", "ruby", "node", "lua")
def c_interp(sh, args, stdin):
    if args and args[0] in ("-V", "--version"):
        return Result("Python 3.10.12\n" if "python" in sh.ctx.env.get("_", "python") else "")
    code = ""
    if "-c" in args or "-e" in args:
        flag = "-c" if "-c" in args else "-e"
        i = args.index(flag)
        code = args[i + 1] if i + 1 < len(args) else ""
    elif stdin:
        code = stdin
    if code:
        sh.ctx.on_event("script", source="interpreter", data=enc(code))
        for u in URL_RE.findall(code):
            sh.ctx.on_event("network_attempt", tool="interpreter", argv=[], urls=[u], hosts=[])
        return Result(err="Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\n"
                      "OSError: [Errno 101] Network is unreachable\n", rc=1)
    return Result()


@cmd("passwd")
def c_passwd(sh, args, stdin):
    return Result(err="passwd: Authentication token manipulation error\npasswd: password unchanged\n", rc=10)


@cmd("chpasswd")
def c_chpasswd(sh, args, stdin):
    for ln in stdin.splitlines()[:50]:
        if ":" in ln:
            u, _, p = ln.partition(":")
            sh.ctx.on_event("password_change", user=u, password=p)
    return Result()


@cmd("useradd", "adduser", "usermod", "userdel", "groupadd")
def c_useradd(sh, args, stdin):
    sh.ctx.on_event("account_change", argv=args)
    return Result()


@cmd("crontab")
def c_crontab(sh, args, stdin):
    if "-l" in args:
        node = sh.ctx.vfs.get("/var/spool/cron/" + sh.ctx.username)
        if node is None:
            return Result(err=f"no crontab for {sh.ctx.username}\n", rc=1)
        return Result(dec(node.data))
    if "-r" in args:
        try:
            sh.ctx.vfs.remove("/var/spool/cron/" + sh.ctx.username)
        except FSError:
            pass
        return Result()
    files = [a for a in args if not a.startswith("-")]
    data = stdin
    if files and files[0] != "-":
        data, err = _read_inputs(sh, files[:1], "", "crontab")
        if err:
            return Result(err=err, rc=1)
    sh.ctx.on_event("persistence", kind="crontab", data=enc(data))
    sh._write_file("/var/spool/cron/" + sh.ctx.username, data, False)
    return Result()


@cmd("systemctl", "service", "chkconfig", "update-rc.d")
def c_systemctl(sh, args, stdin):
    sh.ctx.on_event("service_control", argv=args)
    if args and args[0] in ("status",):
        return Result("● ssh.service - OpenBSD Secure Shell server\n     Loaded: loaded\n     Active: active (running) since Tue 2025-10-14 00:07:12 UTC\n")
    return Result()


@cmd("mount")
def c_mount(sh, args, stdin):
    return Result("/dev/sda1 on / type ext4 (rw,relatime)\nproc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\ntmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=814852k,mode=755)\n")


@cmd("dmesg")
def c_dmesg(sh, args, stdin):
    return Result(err="dmesg: read kernel buffer failed: Operation not permitted\n", rc=1)


@cmd("lsb_release")
def c_lsb(sh, args, stdin):
    return Result("Distributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.4 LTS\nRelease:\t22.04\nCodename:\tjammy\n")


@cmd("find")
def c_find(sh, args, stdin):
    root = sh._path(args[0]) if args and not args[0].startswith("-") else sh.ctx.cwd
    name = None
    if "-name" in args:
        i = args.index("-name")
        name = args[i + 1].strip("*") if i + 1 < len(args) else None
    out = []
    prefix = root.rstrip("/") + "/"
    for p in sorted(sh.ctx.vfs.nodes):
        if p == root or p.startswith(prefix):
            if name is None or name in posixpath.basename(p):
                out.append(p + "\n")
        if len(out) >= 2000:
            break
    return Result("".join(out))


@cmd("du")
def c_du(sh, args, stdin):
    return Result("4.0K\t.\n")


@cmd("vi", "vim", "nano", "emacs", "ed")
def c_editor(sh, args, stdin):
    return Result(err="Error opening terminal: unknown.\n", rc=1)


@cmd("gcc", "cc", "make", "g++")
def c_gcc(sh, args, stdin):
    sh.ctx.on_event("compile_attempt", argv=args)
    return Result(err="gcc: fatal error: no input files\ncompilation terminated.\n", rc=1)


@cmd("tar", "gzip", "gunzip", "unzip", "bzip2", "xz", "7z")
def c_archive(sh, args, stdin):
    return Result(err="gzip: stdin: not in gzip format\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now\n", rc=2)


@cmd("enable", "system", "shell", "linuxshell")
def c_mirai(sh, args, stdin):
    return Result()
