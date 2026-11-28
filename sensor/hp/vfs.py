"""In-memory, per-session virtual filesystem.

Nothing here touches the real filesystem.  Each SSH session gets a private
copy-on-write overlay over a shared immutable base image; writes are capped in
total size and file count and vanish when the session ends.
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass, field

MAX_SESSION_BYTES = 4 * 1024 * 1024
MAX_SESSION_FILES = 1000
MAX_FILE_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Node:
    kind: str  # "d" | "f" | "l"
    data: bytes = b""
    mode: int = 0o644
    owner: str = "root"
    mtime: str = "Nov 14  2023"
    target: str = ""  # symlink target


class FSError(Exception):
    pass


def _d(mode: int = 0o755, owner: str = "root") -> Node:
    return Node("d", mode=mode, owner=owner)


def _f(text: str, mode: int = 0o644, owner: str = "root") -> Node:
    return Node("f", data=text.encode(), mode=mode, owner=owner)


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
sshd:x:106:65534::/run/sshd:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
mysql:x:113:118:MySQL Server,,,:/nonexistent:/bin/false
"""

CPUINFO_ONE = """processor\t: {n}
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 85
model name\t: Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz
stepping\t: 4
cpu MHz\t\t: 2394.374
cache size\t: 28160 KB
physical id\t: 0
siblings\t: 4
core id\t\t: {n}
cpu cores\t: 4
flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch avx2 avx512f
bogomips\t: 4788.74

"""

MEMINFO = """MemTotal:        8148508 kB
MemFree:          912344 kB
MemAvailable:    5873120 kB
Buffers:          301268 kB
Cached:          4471732 kB
SwapCached:            0 kB
SwapTotal:       2097148 kB
SwapFree:        2097148 kB
"""


def build_base(hostname: str) -> dict[str, Node]:
    fs: dict[str, Node] = {}
    for d in [
        "/", "/bin", "/boot", "/dev", "/etc", "/etc/ssh", "/etc/cron.d", "/etc/init.d", "/home",
        "/home/ubuntu", "/lib", "/lib64", "/media", "/mnt", "/opt", "/proc", "/root", "/root/.ssh",
        "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib",
        "/usr/local", "/usr/local/bin", "/usr/share", "/var", "/var/log", "/var/tmp", "/var/www",
        "/var/www/html", "/var/lib", "/var/spool", "/var/spool/cron", "/dev/shm",
    ]:
        fs[d] = _d()
    fs["/tmp"] = _d(0o1777)
    fs["/var/tmp"] = _d(0o1777)
    fs["/dev/shm"] = _d(0o1777)
    fs["/root"] = _d(0o700)
    fs["/root/.ssh"] = _d(0o700)
    fs["/home/ubuntu"] = _d(0o750, "ubuntu")
    files = {
        "/etc/passwd": _f(PASSWD),
        "/etc/shadow": _f(
            "root:$6$Vf3oP1sH$J0h8/2PZk3Wq7aG1y0nUoU9u3yM8bF5n8RzX0e1b2iTt0Yp7g1bWZ5mR3xkS0Q8vK7nL9oP2qD4eF6gH8jJ0k.:19675:0:99999:7:::\n"
            "ubuntu:$6$Qm9kL2aB$hT5yU8iO3pA6sD9fG2hJ5kL8zX1cV4bN7mQ0wE3rT6yU9iO2pA5sD8fG1hJ4kL7zX0cV3bN6mQ9wE2rT5yU8i.:19675:0:99999:7:::\n",
            0o640,
        ),
        "/etc/group": _f("root:x:0:\nadm:x:4:syslog,ubuntu\nsudo:x:27:ubuntu\nwww-data:x:33:\nubuntu:x:1000:\n"),
        "/etc/hostname": _f(hostname + "\n"),
        "/etc/hosts": _f(f"127.0.0.1 localhost\n127.0.1.1 {hostname}\n::1 ip6-localhost ip6-loopback\n"),
        "/etc/resolv.conf": _f("nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"),
        "/etc/os-release": _f(
            'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
            'VERSION="22.04.4 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n'
            'HOME_URL="https://www.ubuntu.com/"\nUBUNTU_CODENAME=jammy\n'
        ),
        "/etc/issue": _f("Ubuntu 22.04.4 LTS \\n \\l\n\n"),
        "/etc/crontab": _f(
            "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"
            "17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n"
        ),
        "/etc/ssh/sshd_config": _f("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM yes\nX11Forwarding yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n"),
        "/proc/cpuinfo": _f("".join(CPUINFO_ONE.format(n=i) for i in range(4))),
        "/proc/meminfo": _f(MEMINFO),
        "/proc/version": _f("Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n"),
        "/proc/uptime": _f("3912841.27 15468301.66\n"),
        "/root/.bashrc": _f("# ~/.bashrc\n[ -z \"$PS1\" ] && return\nHISTCONTROL=ignoreboth\nalias ll='ls -alF'\n"),
        "/root/.profile": _f("if [ \"$BASH\" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\nmesg n 2> /dev/null || true\n"),
        "/root/.ssh/authorized_keys": _f("", 0o600),
        "/home/ubuntu/.bashrc": _f("# ~/.bashrc\n", 0o644, "ubuntu"),
        "/var/www/html/index.html": _f("<html><body><h1>It works!</h1></body></html>\n"),
        "/var/log/auth.log": _f("", 0o640),
        "/var/log/syslog": _f("", 0o640),
        "/dev/null": Node("f", mode=0o666),
    }
    fs.update(files)
    bins = (
        "bash sh ls cat cp mv rm mkdir rmdir echo ps grep sed awk chmod chown touch uname hostname "
        "date sleep kill tar gzip which wget curl ping ss netstat ip ifconfig mount df du free id "
        "whoami su sudo passwd head tail wc base64 env top uptime w who last nproc lscpu crontab "
        "history perl python3 nano vi apt apt-get dpkg systemctl service busybox scp ssh ftp tftp "
        "nc nohup chattr lsattr find history unset export clear pwd cd exit logout"
    ).split()
    for b in bins:
        fs["/usr/bin/" + b] = Node("f", data=b"\x7fELF\x02\x01\x01" + b"\x00" * 9, mode=0o755)
    return fs


@dataclass
class VFS:
    base: dict[str, Node]
    nodes: dict[str, Node] = field(default_factory=dict)
    used_bytes: int = 0
    written_files: int = 0

    def __post_init__(self) -> None:
        self.nodes = dict(self.base)  # shallow copy: Node objects are immutable

    @staticmethod
    def norm(cwd: str, path: str, home: str) -> str:
        if path == "~" or path.startswith("~/"):
            path = home + path[1:]
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        p = posixpath.normpath(path)
        if p.startswith("//"):
            p = "/" + p.lstrip("/")
        return p

    def get(self, path: str) -> Node | None:
        return self.nodes.get(path)

    def isdir(self, path: str) -> bool:
        n = self.nodes.get(path)
        return n is not None and n.kind == "d"

    def listdir(self, path: str) -> list[str]:
        prefix = path.rstrip("/") + "/"
        out = []
        for p in self.nodes:
            if p != path and p.startswith(prefix) and "/" not in p[len(prefix):]:
                out.append(p[len(prefix):])
        return sorted(out)

    def _check_parent(self, path: str) -> None:
        parent = posixpath.dirname(path) or "/"
        if not self.isdir(parent):
            raise FSError("No such file or directory")

    def write(self, path: str, data: bytes, append: bool = False, owner: str = "root") -> None:
        if path == "/dev/null":
            return
        if path.startswith(("/proc", "/sys")):
            raise FSError("Permission denied")
        self._check_parent(path)
        old = self.nodes.get(path)
        if old is not None and old.kind == "d":
            raise FSError("Is a directory")
        new = (old.data if (append and old) else b"") + data
        if len(new) > MAX_FILE_BYTES:
            raise FSError("No space left on device")
        delta = len(new) - (len(old.data) if old else 0)
        if self.used_bytes + delta > MAX_SESSION_BYTES or self.written_files >= MAX_SESSION_FILES:
            raise FSError("No space left on device")
        self.used_bytes += max(0, delta)
        self.written_files += 1
        mode = old.mode if old else 0o644
        self.nodes[path] = Node("f", data=new, mode=mode, owner=owner, mtime="Nov 28 07:00")

    def mkdir(self, path: str, parents: bool = False) -> None:
        if path in self.nodes:
            if parents and self.isdir(path):
                return
            raise FSError("File exists")
        if parents:
            parts = path.strip("/").split("/")
            cur = ""
            for part in parts:
                cur += "/" + part
                if cur not in self.nodes:
                    if len(self.nodes) > len(self.base) + MAX_SESSION_FILES:
                        raise FSError("No space left on device")
                    self.nodes[cur] = _d()
            return
        self._check_parent(path)
        if len(self.nodes) > len(self.base) + MAX_SESSION_FILES:
            raise FSError("No space left on device")
        self.nodes[path] = _d()

    def remove(self, path: str, recursive: bool = False) -> None:
        n = self.nodes.get(path)
        if n is None:
            raise FSError("No such file or directory")
        if path in ("/", "/proc", "/sys", "/dev"):
            raise FSError("Device or resource busy")
        if n.kind == "d":
            if not recursive:
                raise FSError("Is a directory")
            prefix = path.rstrip("/") + "/"
            for p in [p for p in self.nodes if p.startswith(prefix)]:
                del self.nodes[p]
        del self.nodes[path]

    def chmod(self, path: str, mode: int) -> None:
        n = self.nodes.get(path)
        if n is None:
            raise FSError("No such file or directory")
        self.nodes[path] = Node(n.kind, n.data, mode & 0o7777, n.owner, n.mtime, n.target)

    def copy(self, src: str, dst: str) -> None:
        n = self.nodes.get(src)
        if n is None:
            raise FSError("No such file or directory")
        if n.kind == "d":
            raise FSError("-r not specified; omitting directory")
        if self.isdir(dst):
            dst = posixpath.join(dst, posixpath.basename(src))
        self.write(dst, n.data)
        self.chmod(dst, n.mode)
