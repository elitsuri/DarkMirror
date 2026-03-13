"""
DarkMirror — Emulated Linux shell.
Provides realistic-looking responses for common commands while keeping state
(current directory, etc.) per-session. Payload commands (wget/curl/tftp) are
flagged for the caller to handle separately.
"""
import re
import random
from datetime import datetime
from typing import Tuple, Optional

# Returned by process_command when a download intent is detected
DOWNLOAD_INTENT = "__DOWNLOAD__"
# Returned when the user types exit / logout
EXIT_INTENT = "__EXIT__"


class ShellEmulator:
    def __init__(self, hostname: str = "router", prompt_template: str = "root@{hostname}:~# "):
        self.hostname = hostname
        self._prompt_tpl = prompt_template
        self._cwd = "/root"
        self._env = {
            "HOME": "/root",
            "PATH": "/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin:/root/bin",
            "SHELL": "/bin/sh",
            "USER": "root",
            "LOGNAME": "root",
            "TERM": "xterm-256color",
            "PS1": "\\u@\\h:\\w\\$ ",
        }

    @property
    def prompt(self) -> str:
        short = self._cwd.replace("/root", "~")
        return f"root@{self.hostname}:{short}# "

    def process_command(self, raw_line: str) -> Tuple[str, Optional[str]]:
        """
        Returns (output_text, intent).
        intent is DOWNLOAD_INTENT, EXIT_INTENT, or None.
        output_text is the text to send back to the attacker.
        """
        line = raw_line.strip()
        if not line:
            return ("", None)

        # Tokenise — handle simple variable expansion and quoted strings
        parts = _tokenise(line)
        cmd = parts[0].lower() if parts else ""
        args = parts[1:]

        # ── exit / logout ────────────────────────────────────────────── #
        if cmd in ("exit", "logout", "quit"):
            return ("", EXIT_INTENT)

        # ── download commands — flag for caller ──────────────────────── #
        if cmd in ("wget", "curl", "tftp", "fetch"):
            return (_fake_download_output(cmd, args), DOWNLOAD_INTENT)

        # ── shell built-ins ───────────────────────────────────────────── #
        if cmd == "cd":
            return (self._cd(args), None)
        if cmd == "pwd":
            return (self._cwd, None)
        if cmd == "echo":
            return (" ".join(args), None)
        if cmd == "export":
            return ("", None)
        if cmd == "env" or cmd == "printenv":
            return (_env_output(self._env), None)
        if cmd == "source" or cmd == ".":
            return ("", None)
        if cmd == "alias":
            return ("", None)
        if cmd == "unset":
            return ("", None)
        if cmd == "true":
            return ("", None)
        if cmd == "false":
            return ("", None)

        # ── identity ──────────────────────────────────────────────────── #
        if cmd == "whoami":
            return ("root", None)
        if cmd == "id":
            return ("uid=0(root) gid=0(root) groups=0(root)", None)
        if cmd == "hostname":
            return (self.hostname, None)

        # ── filesystem ───────────────────────────────────────────────── #
        if cmd == "ls":
            return (_ls(self._cwd, args), None)
        if cmd == "cat":
            return (_cat(self._cwd, args), None)
        if cmd == "head":
            return (_head(self._cwd, args), None)
        if cmd == "find":
            return (_find(args), None)
        if cmd == "file":
            return ("data", None)
        if cmd in ("mkdir", "rmdir"):
            return ("", None)
        if cmd in ("rm", "mv", "cp", "ln"):
            return ("", None)
        if cmd == "touch":
            return ("", None)
        if cmd == "chmod":
            return ("", None)
        if cmd == "chown":
            return ("", None)
        if cmd == "stat":
            return (_stat(args), None)

        # ── system info ──────────────────────────────────────────────── #
        if cmd == "uname":
            return (_uname(args), None)
        if cmd == "uptime":
            return (_uptime(), None)
        if cmd == "df":
            return (_df(), None)
        if cmd == "free":
            return (_free(), None)
        if cmd == "dmesg":
            return (_dmesg(), None)

        # ── processes ────────────────────────────────────────────────── #
        if cmd in ("ps", "top"):
            return (_ps(args), None)
        if cmd in ("kill", "killall"):
            return ("", None)
        if cmd == "pgrep":
            return ("1\n2\n3", None)

        # ── network ──────────────────────────────────────────────────── #
        if cmd == "ifconfig":
            return (_ifconfig(), None)
        if cmd == "ip":
            return (_ip(args), None)
        if cmd == "netstat":
            return (_netstat(args), None)
        if cmd == "ss":
            return (_netstat(args), None)
        if cmd == "ping":
            return (_ping(args), None)
        if cmd == "nslookup":
            return ("Server:\t\t8.8.8.8\nAddress:\t8.8.8.8#53\n\nNon-authoritative answer:", None)
        if cmd == "iptables":
            return (_iptables(args), None)

        # ── package managers / installer tricks ──────────────────────── #
        if cmd in ("apt", "apt-get", "yum", "opkg", "apk"):
            return ("E: Could not open lock file /var/lib/dpkg/lock - open (13: Permission denied)", None)

        # ── text tools ───────────────────────────────────────────────── #
        if cmd in ("grep", "egrep", "fgrep"):
            return ("", None)
        if cmd == "awk":
            return ("", None)
        if cmd == "sed":
            return ("", None)
        if cmd == "cut":
            return ("", None)
        if cmd == "sort":
            return ("", None)
        if cmd == "wc":
            return ("      0       0       0", None)

        # ── cron / init ──────────────────────────────────────────────── #
        if cmd in ("crontab", "cron"):
            return ("no crontab for root", None)
        if cmd in ("systemctl", "service", "rc.d"):
            return ("-sh: systemctl: not found", None)

        # ── scripting ────────────────────────────────────────────────── #
        if cmd in ("sh", "bash", "ash", "/bin/sh", "/bin/bash"):
            return ("", None)
        if cmd == "python" or cmd.startswith("python"):
            return ("Python 2.7.18 (default, Mar  8 2021, 13:02:45)\n[GCC 9.3.0] on linux2\n>>> ", None)
        if cmd == "perl":
            return ("", None)

        # ── misc ─────────────────────────────────────────────────────── #
        if cmd == "history":
            return (_history(), None)
        if cmd == "help":
            return (_help(), None)
        if cmd == "clear":
            return ("\033[2J\033[H", None)
        if cmd == "passwd":
            return ("passwd: Authentication token manipulation error", None)
        if cmd in ("su", "sudo"):
            return ("su: must be run from a terminal", None)
        if cmd == "date":
            return (datetime.now().strftime("%a %b %d %H:%M:%S UTC %Y"), None)
        if cmd == "sleep":
            return ("", None)
        if cmd == "reboot":
            return ("", EXIT_INTENT)
        if cmd == "halt":
            return ("", EXIT_INTENT)

        # ── execution attempts (./something) ─────────────────────────── #
        if line.startswith("./") or line.startswith("/tmp/") or line.startswith("/var/"):
            return (f"sh: {parts[0]}: Permission denied", None)

        # ── unknown command ───────────────────────────────────────────── #
        return (f"-sh: {cmd}: command not found", None)

    def _cd(self, args) -> str:
        if not args or args[0] in ("~", "/root"):
            self._cwd = "/root"
        elif args[0] == "/":
            self._cwd = "/"
        elif args[0] == "..":
            if self._cwd != "/":
                self._cwd = "/".join(self._cwd.rstrip("/").split("/")[:-1]) or "/"
        elif args[0].startswith("/"):
            self._cwd = args[0].rstrip("/") or "/"
        else:
            candidate = (self._cwd.rstrip("/") + "/" + args[0])
            self._cwd = candidate
        return ""


# ────────────────────────────────────────────────────────────────────────── #
# Response generators
# ────────────────────────────────────────────────────────────────────────── #

_LS_ROOT = """\
drwxr-xr-x  2 root root  4096 Jan 15 03:42 bin
drwxr-xr-x  3 root root  3880 Jan 15 03:42 dev
drwxr-xr-x 53 root root  4096 Jan 15 03:42 etc
drwxr-xr-x  3 root root  4096 Jan 15 03:42 home
lrwxrwxrwx  1 root root    33 Jan 15 03:42 initrd.img -> boot/initrd.img-4.15.0-20-generic
dr-xr-xr-x 65 root root     0 Jan 15 03:42 proc
drwx------  3 root root  4096 Jan 15 03:42 root
drwxr-xr-x 15 root root   460 Jan 15 03:42 run
drwxr-xr-x  2 root root  4096 Jan 15 03:42 sbin
drwxr-xr-x 13 root root  4096 Jan 15 03:42 sys
drwxrwxrwt  8 root root  4096 Jan 15 07:11 tmp
drwxr-xr-x 10 root root  4096 Jan 15 03:42 usr
drwxr-xr-x 13 root root  4096 Jan 15 03:42 var"""

_LS_HOME = """\
drwxr-xr-x 3 root root 4096 Jan 15 03:42 .
drwxr-xr-x 3 root root 4096 Jan 15 03:42 ..
-rw------- 1 root root  220 Jan 15 03:42 .bash_logout
-rw-r--r-- 1 root root 3771 Jan 15 03:42 .bashrc
drwx------ 2 root root 4096 Jan 15 03:42 .cache
-rw-r--r-- 1 root root  807 Jan 15 03:42 .profile"""

_PASSWD = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
syslog:x:101:104::/home/syslog:/bin/false
messagebus:x:102:106::/var/run/dbus:/bin/false"""

_SHADOW = """\
root:$1$xyz$aabbccddeeff00112233:17000:0:99999:7:::
daemon:*:17000:0:99999:7:::
bin:*:17000:0:99999:7:::"""

_HOSTS = """\
127.0.0.1	localhost
127.0.1.1	router
::1		localhost ip6-localhost ip6-loopback
ff02::1		ip6-allnodes
ff02::2		ip6-allrouters"""

_PROC_CPUINFO = """\
processor	: 0
vendor_id	: MIPS
cpu family	: 24KC
model name	: MIPS 24Kc V7.4
stepping	: 0
cpu MHz		: 575.000
cache size	: 4 KB
physical id	: 0
siblings	: 1
core id		: 0
cpu cores	: 1
bogomips	: 1147.00
Hardware	: Netgear DGN2200"""

_PROC_VERSION = "Linux version 3.14.77 (root@buildhost) (gcc version 4.8.3) #1 SMP PREEMPT Mon Jan 15 03:42:00 UTC 2024"

_PROC_MEMINFO = """\
MemTotal:         126968 kB
MemFree:           23716 kB
MemAvailable:      61892 kB
Buffers:            4096 kB
Cached:            38400 kB
SwapTotal:             0 kB
SwapFree:              0 kB"""


def _ls(cwd: str, args: list) -> str:
    show_all = "-a" in args or "-la" in args or "-al" in args or "-l" in args
    if cwd == "/" or not cwd:
        return _LS_ROOT
    if "/root" in cwd or cwd == "~":
        return _LS_HOME
    # Generic response for other dirs
    return ""


def _cat(cwd: str, args: list) -> str:
    if not args:
        return ""
    path = args[0].lower()
    if "passwd" in path:
        return _PASSWD
    if "shadow" in path:
        return "cat: /etc/shadow: Permission denied"
    if "hosts" in path:
        return _HOSTS
    if "cpuinfo" in path:
        return _PROC_CPUINFO
    if "meminfo" in path:
        return _PROC_MEMINFO
    if "version" in path:
        return _PROC_VERSION
    if "resolv" in path:
        return "nameserver 8.8.8.8\nnameserver 8.8.4.4"
    if "issue" in path:
        return "Ubuntu 18.04.5 LTS \\n \\l"
    if "os-release" in path:
        return ('NAME="Ubuntu"\nVERSION="18.04.5 LTS (Bionic Beaver)"\n'
                'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 18.04.5 LTS"\n'
                'VERSION_ID="18.04"\nHOME_URL="https://www.ubuntu.com/"\n')
    return f"cat: {args[0]}: No such file or directory"


def _head(cwd: str, args: list) -> str:
    lines = _cat(cwd, args).split("\n")
    return "\n".join(lines[:10])


def _find(args: list) -> str:
    return ""


def _stat(args: list) -> str:
    if not args:
        return ""
    return (f"  File: {args[0]}\n  Size: 4096\t\tBlocks: 8\t IO Block: 4096\tdirectory\n"
            "Device: fd00h/64768d\tInode: 2\tLinks: 20\n"
            "Access: (0755/drwxr-xr-x) Uid: (0/root) Gid: (0/root)\n"
            "Access: 2024-01-15 03:42:00.000000000 +0000\n"
            "Modify: 2024-01-15 03:42:00.000000000 +0000\n"
            "Change: 2024-01-15 03:42:00.000000000 +0000")


def _uname(args: list) -> str:
    full = "Linux router 3.14.77 #1 SMP PREEMPT Mon Jan 15 03:42:00 UTC 2024 mips GNU/Linux"
    if "-a" in args:
        return full
    if "-r" in args:
        return "3.14.77"
    if "-n" in args:
        return "router"
    if "-m" in args:
        return "mips"
    return "Linux"


def _uptime() -> str:
    h = random.randint(1, 72)
    m = random.randint(0, 59)
    return (f" {datetime.now().strftime('%H:%M:%S')} up {h}:{m:02d},  1 user,  "
            f"load average: 0.{random.randint(10,99)}, 0.{random.randint(10,99)}, 0.{random.randint(10,99)}")


def _df() -> str:
    return (
        "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
        "rootfs                 7634944   1234567   6400377  17% /\n"
        "tmpfs                    65536      1024     64512   2% /tmp\n"
        "tmpfs                    65536         4     65532   1% /dev\n"
    )


def _free() -> str:
    return (
        "             total       used       free     shared    buffers     cached\n"
        "Mem:        126968      87452      39516          0       4096      38400\n"
        "-/+ buffers/cache:      44956      82012\n"
        "Swap:            0          0          0\n"
    )


def _dmesg() -> str:
    return (
        "[    0.000000] Initializing cgroup subsys cpuset\n"
        "[    0.000000] Linux version 3.14.77\n"
        "[    0.618000] NET: Registered PF_INET6 protocol family\n"
        "[    1.204000] eth0: link up 100Mbps full-duplex\n"
        "[    2.001000] eth1: link up 100Mbps full-duplex\n"
    )


def _ps(args: list) -> str:
    return (
        "  PID TTY      STAT   TIME COMMAND\n"
        "    1 ?        Ss     0:01 /sbin/init\n"
        "    2 ?        S      0:00 [kthreadd]\n"
        "  176 ?        Ss     0:00 /usr/sbin/dropbear -R\n"
        "  215 ?        Ss     0:00 /usr/sbin/uhttpd -f -h /www -r router -x /cgi-bin\n"
        "  247 ?        S      0:00 /sbin/netifd\n"
        "  412 pts/0    Ss     0:00 -ash\n"
        "  413 pts/0    R+     0:00 ps\n"
    )


def _ifconfig() -> str:
    return (
        "br-lan    Link encap:Ethernet  HWaddr A4:2B:8C:12:34:56\n"
        "          inet addr:192.168.1.1  Bcast:192.168.1.255  Mask:255.255.255.0\n"
        "          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n"
        "          RX packets:298471 errors:0 dropped:0 overruns:0 frame:0\n"
        "          TX packets:214983 errors:0 dropped:0 overruns:0 carrier:0\n\n"
        "eth0      Link encap:Ethernet  HWaddr A4:2B:8C:12:34:57\n"
        "          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n"
        "          RX packets:512834 errors:0 dropped:0 overruns:0 frame:0\n"
        "          TX packets:489112 errors:0 dropped:0 overruns:0 carrier:0\n\n"
        "lo        Link encap:Local Loopback\n"
        "          inet addr:127.0.0.1  Mask:255.0.0.0\n"
        "          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n"
    )


def _ip(args: list) -> str:
    if args and args[0] in ("addr", "a"):
        return (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "2: br-lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\n"
            "    link/ether a4:2b:8c:12:34:56 brd ff:ff:ff:ff:ff:ff\n"
            "    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan\n"
        )
    if args and args[0] == "route":
        return (
            "default via 203.0.113.1 dev eth0 proto static\n"
            "192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1\n"
        )
    return _ip(["addr"])


def _netstat(args: list) -> str:
    return (
        "Active Internet connections (servers and established)\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
        "tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN\n"
        "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n"
        "tcp        0      0 192.168.1.1:23          192.168.1.100:49216     ESTABLISHED\n"
    )


def _ping(args: list) -> str:
    host = args[0] if args else "localhost"
    return (
        f"PING {host} ({host}): 56 data bytes\n"
        f"64 bytes from {host}: seq=0 ttl=64 time=1.234 ms\n"
        f"64 bytes from {host}: seq=1 ttl=64 time=0.987 ms\n"
        f"--- {host} ping statistics ---\n"
        "2 packets transmitted, 2 packets received, 0% packet loss\n"
    )


def _iptables(args: list) -> str:
    if args and args[0] == "-L":
        return (
            "Chain INPUT (policy ACCEPT)\n"
            "target  prot opt source   destination\n"
            "ACCEPT  all  --  anywhere anywhere state RELATED,ESTABLISHED\n\n"
            "Chain FORWARD (policy DROP)\n\n"
            "Chain OUTPUT (policy ACCEPT)\n"
        )
    return ""


def _env_output(env: dict) -> str:
    return "\n".join(f"{k}={v}" for k, v in env.items())


def _history() -> str:
    return (
        "    1  ls -la\n"
        "    2  cat /etc/passwd\n"
        "    3  uname -a\n"
        "    4  ps aux\n"
        "    5  ifconfig\n"
    )


def _help() -> str:
    return (
        "Built-in commands:\n"
        "  ., :, [, [[, alias, bg, break, builtin, cd, chdir, command, continue,\n"
        "  echo, eval, exec, exit, export, false, fg, getopts, hash, help, history,\n"
        "  jobs, kill, let, local, logout, printf, pwd, read, readonly, return, set,\n"
        "  shift, source, test, times, trap, true, type, ulimit, umask, unalias, unset,\n"
        "  wait\n"
    )


def _fake_download_output(cmd: str, args: list) -> str:
    """Return a convincing fake success message for wget/curl/tftp."""
    url = next((a for a in args if a.startswith("http") or a.startswith("ftp")), "unknown")
    filename = url.split("/")[-1] if "/" in url else "file"
    if cmd == "wget":
        return (
            f"--2024-01-15 07:11:42--  {url}\n"
            "Resolving... done.\n"
            "Connecting... connected.\n"
            "HTTP request sent, awaiting response... 200 OK\n"
            f"Length: {random.randint(10000,500000)} ({random.randint(10,500)}K) [application/octet-stream]\n"
            f"Saving to: '{filename}'\n\n"
            f"{filename}          100%[===================>] {random.randint(10,500)}K  "
            f"{random.randint(100,999)}KB/s    in 0.{random.randint(1,9)}s\n\n"
            f"2024-01-15 07:11:42 ({random.randint(100,999)} KB/s) - '{filename}' saved [{random.randint(10000,500000)}/{random.randint(10000,500000)}]"
        )
    elif cmd == "curl":
        return f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100 {random.randint(10,500)}K  100 {random.randint(10,500)}K    0     0  {random.randint(100,999)}k      0 --:--:-- --:--:-- --:--:-- {random.randint(100,999)}k"
    elif cmd == "tftp":
        return f"Received {random.randint(10000,500000)} bytes in {random.random():.1f} seconds"
    return "Download complete."


def _tokenise(line: str) -> list:
    """Very simple shell tokeniser (handles quoted strings)."""
    return re.findall(r'(?:[^\s"\']+|"[^"]*"|\'[^\']*\')', line)
