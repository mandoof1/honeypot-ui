"""``/proc``, as the kernel this host claims would write it.

Two halves. What is the same for every visitor is built into the tree once,
by :mod:`~.vfs`; what differs — the visitor's own shell and whatever they have
started, stopped or renamed — is :func:`own_entries`, laid over it for one
session. Both come from the process and socket tables everything else uses.
"""

from __future__ import annotations

import ipaddress
import posixpath
import time
from typing import TYPE_CHECKING, Callable, Iterable

from honeypot.core import bootlog, hostfacts, old_logs, webroot
from honeypot.core.hostfacts import Listener, Process
from honeypot.core.identity import HostIdentity

if TYPE_CHECKING:
    from honeypot.core.shell_state import ShellState

_CAPABILITIES = "0000003fffffffff"


def status(identity: HostIdentity, proc: Process, uid: int, cpus: int) -> str:
    vsz, rss, everything = proc.vsz, proc.rss, uid == 0
    letter = proc.stat[:1]
    state = {"R": "R (running)", "I": "I (idle)"}.get(letter, "S (sleeping)")
    memory = "" if proc.kernel else (
        f"VmPeak:\t{vsz:8d} kB\nVmSize:\t{vsz:8d} kB\nVmLck:\t{0:8d} kB\nVmPin:\t{0:8d} kB\nVmHWM:\t{rss:8d} kB\nVmRSS:\t{rss:8d} kB\n"
        f"RssAnon:\t{rss // 4:8d} kB\nRssFile:\t{rss - rss // 4:8d} kB\nRssShmem:\t{0:8d} kB\nVmData:\t{vsz // 9:8d} kB\n"
        f"VmStk:\t{132:8d} kB\nVmExe:\t{880:8d} kB\nVmLib:\t{2212:8d} kB\nVmPTE:\t{56 + vsz // 4096:8d} kB\nVmSwap:\t{0:8d} kB\n"
        f"HugetlbPages:\t{0:8d} kB\nCoreDumping:\t0\nTHP_enabled:\t1\n")
    held = _CAPABILITIES if everything else "0" * 16
    ids = f"{uid}\t{uid}\t{uid}\t{uid}"
    return (
        f"Name:\t{proc.name[:15]}\nUmask:\t{'0000' if proc.kernel else '0022'}\nState:\t{state}\nTgid:\t{proc.pid}\nNgid:\t0\nPid:\t{proc.pid}\n"
        f"PPid:\t{proc.ppid}\nTracerPid:\t0\nUid:\t{ids}\nGid:\t{ids}\nFDSize:\t{64 if proc.kernel else 256}\nGroups:\t{'' if proc.kernel else uid} \n"
        f"NStgid:\t{proc.pid}\nNSpid:\t{proc.pid}\nNSpgid:\t{proc.pid}\nNSsid:\t{proc.pid}\n{memory}Threads:\t1\n"
        f"SigQ:\t0/{identity.mem_kb // 256}\nSigPnd:\t{0:016x}\nShdPnd:\t{0:016x}\nSigBlk:\t{0x10000 if letter == 'S' and proc.name == 'bash' else 0:016x}\n"
        f"SigIgn:\t{0:016x}\nSigCgt:\t{0x180014003 if not proc.kernel else 0:016x}\nCapInh:\t{0:016x}\nCapPrm:\t{held}\nCapEff:\t{held}\n"
        f"CapBnd:\t{_CAPABILITIES}\nCapAmb:\t{0:016x}\nNoNewPrivs:\t0\nSeccomp:\t0\nSpeculation_Store_Bypass:\tvulnerable\n"
        f"Cpus_allowed:\t{(1 << cpus) - 1:x}\nCpus_allowed_list:\t{f'0-{cpus - 1}' if cpus > 1 else '0'}\n"
        f"Mems_allowed:\t{'00000000,' * 31}00000001\nMems_allowed_list:\t0\n"
        f"voluntary_ctxt_switches:\t{proc.pid * 7 % 9000 + 40}\nnonvoluntary_ctxt_switches:\t{proc.pid % 90}\n")


def stat_line(proc: Process, started: float, identity: HostIdentity) -> str:
    ticks = int(max(0.0, started - identity.boot_time) * 100)
    used = bootlog.cpu_seconds(proc.name, proc.pid, time.time() - started, proc.kernel) * 100
    letter = proc.stat[:1]
    return (f"{proc.pid} ({proc.name[:15]}) {letter} {proc.ppid} {proc.pid} {proc.pid} {34816 if proc.tty.startswith('pts') else 0} -1 "
            f"{69238880 if proc.kernel else 4194560} {proc.rss // 3} 0 0 0 {used * 2 // 3 + proc.pid * 13 % 60} {used // 3 + proc.pid * 7 % 40} 0 0 20 0 1 0 {ticks} "
            f"{proc.vsz * 1024} {proc.rss // 4} 18446744073709551615 0 0 0 0 0 0 0 0 65536 1 0 0 17 {proc.pid % identity.cpu_cores} 0 0 0 0 0 "
            "0 0 0 0 0 0 0 0\n")


def limits() -> str:
    rows = [("Max cpu time", "unlimited", "unlimited", "seconds"), ("Max file size", "unlimited", "unlimited", "bytes"),
            ("Max data size", "unlimited", "unlimited", "bytes"), ("Max stack size", "8388608", "unlimited", "bytes"),
            ("Max core file size", "0", "unlimited", "bytes"), ("Max resident set", "unlimited", "unlimited", "bytes"),
            ("Max processes", "63632", "63632", "processes"), ("Max open files", "1024", "1048576", "files"),
            ("Max locked memory", "67108864", "67108864", "bytes"), ("Max address space", "unlimited", "unlimited", "bytes"),
            ("Max file locks", "unlimited", "unlimited", "locks"), ("Max pending signals", "63632", "63632", "signals"),
            ("Max msgqueue size", "819200", "819200", "bytes"), ("Max nice priority", "0", "0", ""),
            ("Max realtime priority", "0", "0", ""), ("Max realtime timeout", "unlimited", "unlimited", "us")]
    return f"{'Limit':<26}{'Soft Limit':<21}{'Hard Limit':<21}Units     \n" + "".join(
        f"{name:<26}{soft:<21}{hard:<21}{unit:<10}\n" for name, soft, hard, unit in rows)


def of_process(identity: HostIdentity, proc: Process, uid: int, started: Callable[[], float]) -> dict[str, Callable[[], str]]:
    """The files in one process's directory, by name."""
    return {
        "cmdline": lambda: "" if proc.kernel else proc.command.replace(" ", "\0") + "\0",
        "comm": lambda: proc.name[:15] + "\n",
        "cgroup": hostfacts.cgroup,
        "status": lambda: status(identity, proc, uid, identity.cpu_cores),
        "stat": lambda: stat_line(proc, started(), identity),
        "statm": lambda: "0 0 0 0 0 0 0\n" if proc.kernel else f"{proc.vsz // 4} {proc.rss // 4} {proc.rss // 6} 220 0 {proc.vsz // 36} 0\n",
        "limits": limits,
        "mounts": lambda: hostfacts.mounts(identity),
        "oom_score": lambda: f"{proc.rss * 1000 // identity.mem_kb}\n",
        "oom_score_adj": lambda: "-1000\n" if proc.name == "sshd" and proc.ppid == 1 else "0\n",
        "oom_adj": lambda: "0\n",
        "loginuid": lambda: "4294967295",
        "maps": lambda: maps(identity, proc),
        **{name: (lambda text=text: text) for name, text in _FIXED.items()},
        "mountinfo": lambda: mountinfo(identity),
        "sched": lambda: sched(proc, max(0.0, time.time() - identity.boot_time)),
        "schedstat": lambda: "%d %d %d\n" % _ran(proc, max(0.0, time.time() - identity.boot_time)),
        "smaps": lambda: _sizes(maps(identity, proc)),
        "wchan": lambda: "0" if proc.stat.startswith("R") else "ep_poll" if not proc.kernel else "rescuer_thread" if "I" in proc.stat else "kthreadd",
    }


#: What reads the same for every process of a host that is no container.
_FIXED = {
    "autogroup": "/autogroup-1 nice 0\n", "auxv": "", "clear_refs": "", "coredump_filter": "00000033\n", "cpuset": "/\n",
    "gid_map": "         0          0 4294967295\n", "io": "rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n",
    "mem": "", "mountstats": "", "numa_maps": "", "pagemap": "", "patch_state": "-1\n", "personality": "00000000\n",
    "projid_map": "         0          0 4294967295\n", "sessionid": "4294967295", "setgroups": "allow\n", "smaps_rollup": "", "stack": "", "syscall": "running\n",
    "timers": "", "timerslack_ns": "50000\n", "uid_map": "         0          0 4294967295\n",
}
_PRIVATE = frozenset("auxv environ io mountstats pagemap patch_state personality stack syscall".split())
_SETTABLE = frozenset("autogroup comm coredump_filter gid_map loginuid oom_adj oom_score_adj projid_map sched setgroups uid_map".split())
_SPACES = {"cgroup": 4026531835, "ipc": 4026531839, "mnt": 4026531840, "net": 4026531992, "pid": 4026531836, "pid_for_children": 4026531836,
           "user": 4026531837, "uts": 4026531838}
_DAEMON = "LANG=en_US.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0INVOCATION_ID={id}\0JOURNAL_STREAM=9:{stream}\0"


def mode_of(name: str, kind: str) -> int:
    """The rights of an entry in a process's directory."""
    if kind == "link":
        return 0o777
    if kind == "dir":
        return {"fd": 0o500, "fdinfo": 0o500, "map_files": 0o500, "ns": 0o511}.get(name, 0o555)
    return (0o400 if name in _PRIVATE else 0o600 if name == "mem" else 0o200 if name == "clear_refs" else 0o666 if name == "timerslack_ns"
            else 0o644 if name in _SETTABLE else 0o444)


def directory_of(identity: HostIdentity, proc: Process, uid: int, started: Callable[[], float]) -> dict[str, tuple[str, object]]:
    """All of a process's directory: path in it to (kind, content or target)."""
    files = of_process(identity, proc, uid, started)
    found: dict[str, tuple[str, object]] = {name: ("file", render) for name, render in files.items()}
    found |= {name: ("dir", None) for name in ("attr", "fd", "fdinfo", "map_files", "net", "ns", "task", f"task/{proc.pid}")}
    found |= {f"task/{proc.pid}/{name}": ("file", files[name]) for name in ("cmdline", "comm", "cgroup", "stat", "status")}
    found |= {f"ns/{name}": ("link", f"{name.replace('_for_children', '')}:[{number}]") for name, number in _SPACES.items()}
    found |= {"attr/current": ("file", lambda: "unconfined\n"), "cwd": ("link", "/"), "root": ("link", "/")}
    if proc.kernel:
        return found | {"environ": ("file", lambda: "")}
    rng = hostfacts.seeded(identity, f"process:{proc.pid}")
    stream, invocation = rng.randint(17000, 39000), f"{rng.getrandbits(128):032x}"
    first = f"HOME=/\0TERM=linux\0BOOT_IMAGE=/boot/vmlinuz-{identity.kernel}\0" if proc.pid == 1 else _DAEMON.format(id=invocation, stream=stream)
    found |= {"environ": ("file", lambda: first), "exe": ("link", executable(proc)), "fd/0": ("link", "/dev/null")}
    for number in (1, 2):
        found[f"fd/{number}"] = "link", "/dev/null" if proc.pid == 1 else f"socket:[{stream}]"
    found["fd/3"] = "link", "anon_inode:[eventpoll]"
    return found


def mountinfo(identity: HostIdentity) -> str:
    rows = [row.split() for row in hostfacts.mounts(identity).splitlines()]
    root = next((number for number, row in enumerate(rows, 22) if row[1] == "/"), 22)
    text = ""
    for number, (device, place, kind, options, *_rest) in enumerate(rows, 22):
        above = 1 if place == "/" else root
        text += (f"{number} {above} {'252:1' if kind == 'ext4' else f'0:{number - 1}'} / {place} {options.split(',size')[0].split(',errors')[0]} "
                 f"shared:{number - 20} - {kind} {device} rw\n")
    return text


def _ran(proc: Process, up: float) -> tuple[int, int, int]:
    """Nanoseconds run and waited, and how often: more for the big ones."""
    share = (proc.pid * 7919 % 1000 + 40) / 1000 * (0.00002 if proc.kernel else 0.0002)
    return int(up * share * 1e9), int(up * share * 4e7), int(up * share * 9000) + 3


def sched(proc: Process, up: float) -> str:
    ran, _waited, times = _ran(proc, up)
    rows = [("se.exec_start", f"{up * 1000:.6f}"), ("se.vruntime", f"{ran / 1e6:.6f}"), ("se.sum_exec_runtime", f"{ran / 1e6:.6f}"),
            ("se.nr_migrations", str(times // 40)), ("nr_switches", str(times)), ("nr_voluntary_switches", str(times - times // 30)),
            ("nr_involuntary_switches", str(times // 30)), ("se.load.weight", "1048576"), ("se.runnable_weight", "1048576"), ("policy", "0"), ("prio", "120")]
    return (f"{proc.name[:15]} ({proc.pid}, #threads: 1)\n" + "-" * 67 + "\n" + "".join(f"{name:<45}:{value:>21}\n" for name, value in rows))


def _sizes(rows: str) -> str:
    """``smaps``: the map, with what each part of it takes."""
    out = []
    for row in rows.splitlines():
        first, last = (int(end, 16) for end in row.split(" ", 1)[0].split("-"))
        size = (last - first) // 1024
        out.append(f"{row}\nSize:           {size:8d} kB\nKernelPageSize:        4 kB\nMMUPageSize:           4 kB\nRss:            {size // 2:8d} kB\n"
                   f"Pss:            {size // 3:8d} kB\nSwap:                  0 kB\nTHPeligible:    0\n")
    return "".join(out)


def maps(identity: HostIdentity, proc: Process) -> str:
    """The memory map: the program, the C library, the heap and the stack."""
    if proc.kernel or proc.command.startswith("("):
        return ""
    rng = hostfacts.seeded(identity, f"maps:{proc.pid}")
    base, library, stack = 0x55 << 40 | rng.randrange(1 << 28) << 12, 0x7F << 40 | rng.randrange(1 << 27) << 12, 0x7FFC << 32 | rng.randrange(1 << 20) << 12
    path, shared = executable(proc), "/usr/lib/x86_64-linux-gnu/libc-2.31.so"
    rows = [(base, 0x2D, "r--p", 0, path, 1318), (base + 0x2D000, 0xB1, "r-xp", 0x2D000, path, 1318), (base + 0xDE000, 0x37, "r--p", 0xDE000, path, 1318),
            (base + 0x116000, 4, "r--p", 0x115000, path, 1318), (base + 0x11A000, 9, "rw-p", 0x119000, path, 1318),
            (base + 0x1F40000, 0x21, "rw-p", 0, "[heap]", 0),
            (library, 0x22, "r--p", 0, shared, 3672), (library + 0x22000, 0x178, "r-xp", 0x22000, shared, 3672),
            (library + 0x19A000, 0x4E, "r--p", 0x19A000, shared, 3672), (library + 0x1E8000, 4, "r--p", 0x1E7000, shared, 3672),
            (library + 0x1EC000, 2, "rw-p", 0x1EB000, shared, 3672), (stack, 0x21, "rw-p", 0, "[stack]", 0), (stack + 0x5A000, 1, "r-xp", 0, "[vdso]", 0)]
    return "".join(f"{f'{at:x}-{at + pages * 4096:x} {rights} {offset:08x} {252 if inode else 0:02x}:{1 if inode else 0:02x} {inode} ':<73}{name}\n"
                   for at, pages, rights, offset, name, inode in rows)


#: Programs known by their name only that are not in ``/usr/sbin``.
_WHERE = {name: f"/usr/bin/{name}" for name in "bash dash screen tmux perl sleep".split()} | {"-bash": "/usr/bin/bash", "sh": "/usr/bin/dash"}


def on_path(shell: "ShellState", fs, name: str) -> str:
    """The file ``PATH`` leads to for a name, or nothing."""
    from honeypot.core.commands import search_path

    places = (posixpath.join(place, name) for place in search_path(shell).split(":")[:32] if place.startswith("/"))
    return next((path for path in places if fs.is_file(path)), "")


def note_program(shell: "ShellState", fs, pid: int, command: str) -> None:
    """Remember what file a program of the visitor's runs from.

    A script runs from its interpreter, and a list of commands from the
    shell. The file may be gone by the time somebody looks.
    """
    words, programs = command.split(None, 1), shell.machine.programs
    found = "/usr/bin/bash"
    if words and "/" in words[0]:
        found = fs.real_path(posixpath.normpath(posixpath.join(shell.cwd, words[0])))
    elif words:
        found = fs.real_path(on_path(shell, fs, words[0]) or found)
    head = fs.read(found, 128) if found in shell.files or found in shell.contents else b""
    if head and head.startswith(b"#!"):
        asked = head[2:].split(b"\n", 1)[0].split()
        found = fs.real_path(asked[0].decode("utf-8", "surrogateescape")) if asked else found
    while len(programs) >= 512:
        del programs[next(iter(programs))]
    programs[pid] = found, shell.cwd


def launch(shell: "ShellState", fs, pid: int, command: str, user: str, **more) -> None:
    """Leave a program of the visitor's running."""
    if pid not in shell.machine.programs:
        note_program(shell, fs, pid, command)
    shell.machine.launch(pid, command, user, **more)


def _still(shell: "ShellState", path: str) -> str:
    """The path as the link in ``/proc`` shows it, once the file may be gone."""
    from honeypot.core.vfs import get_vfs

    there = path in shell.files or path in shell.contents or path in get_vfs().nodes and path not in shell.removed
    return path if there else f"{path} (deleted)"


def executable(proc: Process) -> str:
    """The file it runs from, without the links on the way there."""
    if proc.exe:
        return proc.exe
    first = proc.command.split()[0].lstrip("-").rstrip(":") if proc.command else ""
    first = {"/sbin/init": "/usr/lib/systemd/systemd", "/usr/bin/python3": "/usr/bin/python3.8"}.get(first, first)
    if first.startswith("/"):
        return "/usr" + first if first.startswith(("/bin/", "/sbin/", "/lib/")) else first
    return _WHERE.get(proc.name) or "/usr/sbin/" + proc.name


# -- the network ------------------------------------------------------------------

def _little_endian(address: str) -> str:
    """An address as the kernel prints it: each 32-bit word byte-swapped."""
    packed = ipaddress.ip_address(address).packed
    return "".join(packed[i:i + 4][::-1].hex().upper() for i in range(0, len(packed), 4))


def sockets(listeners: Iterable[Listener], proto: str, uids: dict[str, int], six: bool = False,
            connections: Iterable[tuple[str, int, str, int]] = ()) -> str:
    """``/proc/net/tcp`` and its kin."""
    width = 32 if six else 8
    head = f"  sl  {'local_address':<{width + 6}}{'remote_address' if six else 'rem_address':<{width + 5}} st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    lines = [head + ("" if six else " " * 53)]
    rows = [(s.address, s.port, "::" if six else "0.0.0.0", 0, "0A" if proto == "tcp" else "07", uids.get(s.program, 0))
            for s in listeners if s.proto == proto and (":" in s.address) == six]
    rows += [(local, port, remote, far, "01", 0) for local, port, remote, far in connections if (":" in local) == six]
    for index, (local, port, remote, far, state, uid) in enumerate(rows):
        text = (f"{index:4d}: {_little_endian(local)}:{port:04X} {_little_endian(remote)}:{far:04X} {state} 00000000:00000000 "
                f"{'02:000A7D8C' if state == '01' else '00:00000000'} 00000000 {uid:5d}        0 {21000 + port * 7 % 9000 + index} "
                f"{'4' if state == '01' else '1'} 0000000000000000 100 0 0 10 0")
        lines.append(text if six else f"{text:<149}")
    return "\n".join(lines) + "\n"


def route(identity: HostIdentity) -> str:
    network = ipaddress.ip_network(f"{identity.ip}/24", strict=False).network_address
    rows = [("eth0", "00000000", _little_endian(identity.gateway), "0003", "00000000"),
            ("eth0", _little_endian(str(network)), "00000000", "0001", "00FFFFFF")]
    head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
    return f"{head:<127}\n" + "".join(
        f"{f'{name}{chr(9)}{to}{chr(9)}{by}{chr(9)}{flags}{chr(9)}0{chr(9)}0{chr(9)}0{chr(9)}{mask}{chr(9)}0{chr(9)}0{chr(9)}0':<127}\n"
        for name, to, by, flags, mask in rows)


def arp(identity: HostIdentity) -> str:
    return ("IP address       HW type     Flags       HW address            Mask     Device\n"
            f"{identity.gateway:<16} 0x1         0x2         {hostfacts.gateway_mac(identity)}     *        eth0\n")


# -- the machine --------------------------------------------------------------------

def uptime(identity: HostIdentity) -> str:
    return f"{identity.uptime_seconds:.2f} {identity.uptime_seconds * identity.cpu_cores * 0.97:.2f}\n"


def stat(identity: HostIdentity) -> str:
    """Processor time so far: mostly idle, as the load average says."""
    up = int(identity.uptime_seconds * 100)
    rng = hostfacts.seeded(identity, "procstat")
    rows, total = [], [0] * 10
    for core in range(identity.cpu_cores):
        busy = [int(up * rng.uniform(low, high)) for low, high in ((.002, .004), (0, .0002), (.001, .002))]
        rest = [int(up * rng.uniform(.0001, .0009)), 0, int(up * rng.uniform(.0001, .0003)), int(up * rng.uniform(0, .0002)), 0, 0]
        row = busy + [max(0, up - sum(busy) - sum(rest))] + rest
        total = [a + b for a, b in zip(total, row)]
        rows.append(f"cpu{core} " + " ".join(map(str, row)))
    interrupts = int(identity.uptime_seconds * rng.uniform(90, 260))
    return (f"cpu  {' '.join(map(str, total))}\n" + "\n".join(rows) + f"\nintr {interrupts} 34 9 0 0 0 0 0 0 1 0 0 15 0 0{' 0' * 40}\n"
            f"ctxt {interrupts * 2 + 7}\nbtime {int(identity.boot_time)}\nprocesses {30000 + int(identity.uptime_seconds / 9)}\n"
            f"procs_running 1\nprocs_blocked 0\nsoftirq {interrupts // 2} 0 {interrupts // 5} 3 {interrupts // 9} {interrupts // 40} 0 1 {interrupts // 8} 0 {interrupts // 20}\n")


def interrupts(identity: HostIdentity) -> str:
    cores, rng = identity.cpu_cores, hostfacts.seeded(identity, "interrupts")
    up = identity.uptime_seconds
    rows = [("0", (34, 0), "  IO-APIC   2-edge      timer"), ("1", (9, 0), "  IO-APIC   1-edge      i8042"),
            ("8", (1, 0), "  IO-APIC   8-edge      rtc0"), ("9", (0, 0), "  IO-APIC   9-fasteoi   acpi"),
            ("24", (0, 0), "  PCI-MSI 65536-edge      virtio0-config"), ("25", (0, .8), "  PCI-MSI 65537-edge      virtio0-input.0"),
            ("26", (0, .5), "  PCI-MSI 65538-edge      virtio0-output.0"), ("28", (0, .9), "  PCI-MSI 81921-edge      virtio1-req.0"),
            ("NMI", (0, 0), "  Non-maskable interrupts"), ("LOC", (0, 60), "  Local timer interrupts"), ("RES", (0, 3), "  Rescheduling interrupts"),
            ("CAL", (0, 1), "  Function call interrupts"), ("TLB", (0, .4), "  TLB shootdowns")]
    out = ["    " + "".join(f"{f'CPU{c}':>11}" for c in range(cores)) + "       \n"]
    for name, (fixed, rate), text in rows:
        counts = [(fixed if core == 0 else 0) + int(up * rate * rng.uniform(.6, 1.0)) for core in range(cores)]
        out.append(f"{name:>3}:" + "".join(f"{n:>11}" for n in counts) + f" {text}\n")
    return "".join(out) + "ERR:          0\nMIS:          0\n"


def diskstats(identity: HostIdentity) -> str:
    rng, up = hostfacts.seeded(identity, "diskstats"), identity.uptime_seconds
    reads, writes = int(41000 + up * rng.uniform(.01, .05)), int(9000 + up * rng.uniform(.4, 1.6))
    row = f"{reads} {reads // 7} {reads * 46} {reads // 2} {writes} {writes * 2} {writes * 24} {writes * 2} 0 {writes} {writes * 2} 0 0 0 0"
    loops = "".join(f"   7       {n} loop{n} {40 + n * 9} 0 {900 + n * 77} {6 + n} 0 0 0 0 0 {24 + n} 0 0 0 0 0\n" for n in range(6))
    return loops + f" 252       0 vda {row}\n 252       1 vda1 {row}\n"


MODULES = [("tcp_diag", 16384, 0, "-"), ("inet_diag", 24576, 1, "tcp_diag,"), ("dm_multipath", 32768, 0, "-"), ("scsi_dh_rdac", 16384, 0, "-"),
           ("scsi_dh_emc", 16384, 0, "-"), ("scsi_dh_alua", 20480, 0, "-"), ("kvm_intel", 286720, 0, "-"), ("kvm", 667648, 1, "kvm_intel,"),
           ("input_leds", 16384, 0, "-"), ("joydev", 24576, 0, "-"), ("serio_raw", 20480, 0, "-"),
           ("sch_fq_codel", 20480, 2, "-"), ("msr", 16384, 0, "-"), ("ip_tables", 32768, 0, "-"), ("x_tables", 40960, 1, "ip_tables,"),
           ("autofs4", 45056, 2, "-"), ("btrfs", 1261568, 0, "-"), ("zstd_compress", 167936, 1, "btrfs,"), ("raid10", 61440, 0, "-"),
           ("raid1", 45056, 0, "-"), ("raid0", 24576, 0, "-"), ("multipath", 20480, 0, "-"), ("linear", 20480, 0, "-"),
           ("crct10dif_pclmul", 16384, 1, "-"), ("crc32_pclmul", 16384, 0, "-"), ("ghash_clmulni_intel", 16384, 0, "-"),
           ("aesni_intel", 372736, 0, "-"), ("crypto_simd", 16384, 1, "aesni_intel,"), ("cryptd", 24576, 2, "crypto_simd,ghash_clmulni_intel,"),
           ("glue_helper", 16384, 1, "aesni_intel,"), ("virtio_net", 57344, 0, "-"), ("net_failover", 20480, 1, "virtio_net,"),
           ("virtio_blk", 20480, 2, "-"), ("failover", 16384, 1, "net_failover,"), ("psmouse", 155648, 0, "-"), ("floppy", 81920, 0, "-")]


def modules(rows: list[tuple[str, int, int, str]] | None = None) -> str:
    return "".join(f"{name} {size} {used} {by} Live 0x0000000000000000\n" for name, size, used, by in (MODULES if rows is None else rows))


def cgroups() -> str:
    names = ("cpuset cpu cpuacct blkio memory devices freezer net_cls perf_event net_prio hugetlb pids rdma").split()
    numbers = (4, 7, 7, 9, 11, 10, 12, 5, 2, 5, 6, 8, 3)
    return "#subsys_name\thierarchy\tnum_cgroups\tenabled\n" + "".join(
        f"{name}\t{number}\t{71 if name in ('cpu', 'cpuacct', 'blkio', 'devices') else 116 if name == 'memory' else 79 if name == 'pids' else 1}\t1\n"
        for name, number in zip(names, numbers))


def vmstat(identity: HostIdentity) -> str:
    m = hostfacts.memory(identity)
    return "".join(f"{name} {value}\n" for name, value in (
        ("nr_free_pages", m.free // 4), ("nr_zone_inactive_anon", 310), ("nr_zone_active_anon", m.used // 5), ("nr_mlock", 4620),
        ("nr_dirty", 21), ("nr_writeback", 0), ("pgpgin", 1800000 + int(identity.uptime_seconds)), ("pgpgout", int(identity.uptime_seconds * 11)),
        ("pswpin", 0), ("pswpout", m.swap_used // 4), ("pgfault", int(identity.uptime_seconds * 90)), ("pgmajfault", 9120), ("oom_kill", 0)))


DEVICES = ("Character devices:\n  1 mem\n  4 /dev/vc/0\n  4 tty\n  4 ttyS\n  5 /dev/tty\n  5 /dev/console\n  5 /dev/ptmx\n  5 ttyprintk\n"
           "  7 vcs\n 10 misc\n 13 input\n 21 sg\n 29 fb\n 89 i2c\n108 ppp\n128 ptm\n136 pts\n180 usb\n189 usb_device\n204 ttyMAX\n226 drm\n"
           "242 aux\n248 watchdog\n249 rtc\n250 dax\n251 dimmctl\n252 ndctl\n253 tpm\n254 gpiochip\n\nBlock devices:\n  7 loop\n  8 sd\n"
           "  9 md\n 11 sr\n 65 sd\n 66 sd\n252 virtblk\n253 device-mapper\n254 mdp\n259 blkext\n")


# -- one visitor's own --------------------------------------------------------------

def session_processes(shell: "ShellState", identity: HostIdentity) -> list[tuple[Process, float]]:
    """The login chains and jobs of the visitor's shells, with when each began."""
    from honeypot.core.shell_state import shell_states

    rows = _chain(shell, identity)
    for other in shell_states.beside(shell):
        rows += _chain(other, identity) if other.seated or other.asked else _chain(other, identity)[:1]
    name = shell.acting(shell.username, shell.username == "root")[0]
    rows += [(Process(pid, 1, name, f"SCREEN -dmS {title}", "screen", 8272, 2712, stat="Ss"), shell.login_time)
             for pid, title in shell.sessions if pid]
    return rows


def _chain(shell: "ShellState", identity: HostIdentity) -> list[tuple[Process, float]]:
    """One shell, from the daemon that let it in to what runs in it."""
    if shell.service == "ftp":
        family = identity.ftp_family
        parent = shell.machine.named(identity, family)
        title = f"proftpd: {shell.username} - {shell.client_ip}: IDLE" if family == "proftpd" else "/usr/sbin/vsftpd /etc/vsftpd.conf"
        return [(Process(shell.pid, parent.pid if parent else 1, shell.username, title, family, 7120, 3420, stat="S"), shell.login_time)]
    where, tty = f"@{shell.tty}" if shell.seated else "@notty", shell.seat
    started = f"bash -c {shell.asked}" if shell.asked else "-bash"
    name, is_root = shell.acting(shell.username, shell.username == "root")
    listener = shell.machine.named(identity, "sshd")
    top = shell.pid - 2
    login = shell.username
    rows = [(Process(top, listener.pid if listener else 1, "root", f"sshd: root{where}" if login == "root" else f"sshd: {login} [priv]", "sshd",
                     13920, 9068, stat="Ss"), shell.login_time)]
    if login != "root":
        rows.append((Process(shell.pid - 1, top, login, f"sshd: {login}{where}", "sshd", 14052, 6012, stat="S"), shell.login_time))
    rows.append((Process(shell.pid, top if login == "root" else shell.pid - 1, login, started, "bash", 10048, 5128, tty=tty, stat="Ss"),
                 shell.login_time))
    for job in shell.jobs:
        if not job.running:
            continue
        pid = job.pid
        # A copy of the shell runs anything that is more than one program.
        command = shell.machine.titles.get(pid) or "-bash"
        words = command.split()
        exe, cwd = shell.machine.programs.get(pid, ("/usr/bin/bash", shell.cwd))
        rows.append((Process(pid, shell.pid, name, command, (words[0].rsplit("/", 1)[-1] if words else "bash")[:15] or "bash",
                             8476 + 4 * (pid % 300), 2100 + 4 * (pid % 200), tty=tty, stat="T" if job.stopped is not None else "S", exe=exe, cwd=cwd), job.began))
    for depth, nested in enumerate(shell.nested, 1):
        rows.append((Process(shell.pid + 9 * depth, shell.pid + 9 * (depth - 1), name, nested, nested.lstrip("-").rsplit("/", 1)[-1][:15] or "bash",
                             10024, 5096, tty=tty, stat="S"), shell.login_time))
    return rows


def own_processes(shell: "ShellState", identity: HostIdentity) -> list[tuple[Process, float]]:
    """Those, and the daemons they have left running."""
    machine = shell.machine
    return session_processes(shell, identity) + [
        (proc, when) for proc, when, _unit in machine.launched if machine.alive(proc.pid)]


#: The logs that end with this visitor.
LOGS = ("/var/log/auth.log", "/var/log/syslog", "/var/log/nginx/access.log", "/var/log/apache2/access.log")
LOG_DIRECTORIES = frozenset(posixpath.dirname(path) for path in LOGS)


def written(shell: "ShellState", path: str) -> float:
    """When something was last added to one of those."""
    if path.endswith("/access.log"):
        rows = webroot.access_log(shell.place or shell.client_ip)
        return rows[-1][0] if rows else shell.login_time
    return shell.machine.cron_log[-1][0] if shell.machine.cron_log else shell.login_time


def _hours(shell: "ShellState", identity: HostIdentity, since: float) -> list[tuple[float, int]]:
    """When cron ran the hourly jobs before this visitor came, and as what."""
    last = shell.login_time - (shell.login_time - 17 * 60 - 1) % 3600
    count = int(max(0.0, last - max(since, identity.boot_time + 60)) // 3600) + 1
    return [(last - ago * 3600, 300 + (shell.pid - 309 - ago * 61) % 32468) for ago in range(min(count, 200) - 1, -1, -1)]


def _rotated(identity: HostIdentity, moment: float, weekly: bool) -> float:
    """When logrotate last began a new file: at midnight, or Sunday's."""
    local = hostfacts.local_time(identity, moment)
    days = local.isoweekday() % 7 if weekly else 0
    return moment - (days * 86400 + local.hour * 3600 + local.minute * 60 + local.second)


def journal(shell: "ShellState", identity: HostIdentity) -> str:
    """``/var/log/syslog`` since midnight, with the visitor's own jobs in it."""
    began, login = _rotated(identity, shell.login_time, False), shell.login_time
    logger = shell.machine.named(identity, "rsyslogd")
    rows = old_logs.day_of_syslog(identity, began, login, logger.pid if logger else 640)
    rows += [(when, f"CRON[{pid}]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)") for when, pid in _hours(shell, identity, began)]
    daily = 300 + (shell.pid - 330 - int((login - began - 23101) // 3600) * 61) % 32468
    rows.append((began + 6 * 3600 + 1501, f"CRON[{daily}]: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))"))
    rows = [row for row in rows if identity.boot_time + 60 < row[0] < login]
    if shell.client_ip:
        rows.append((login, f"systemd[1]: Started Session 214 of user {shell.username}."))
    return old_logs.dated(identity, rows + [(when, f"CRON[{pid}]: ({user}) CMD ({command})") for when, pid, user, command in shell.machine.cron_log])


def logins(shell: "ShellState", identity: HostIdentity) -> str:
    """``/var/log/auth.log`` since Sunday; it ends with how this visitor got in."""
    logind = hostfacts.process_named(identity, "systemd-logind")
    pid, account = shell.pid - 2, shell.username

    jobs = [(when, number, "root") for when, number in _hours(shell, identity, _rotated(identity, shell.login_time, True))]
    jobs += [(when, number, user) for when, number, user, _command in shell.machine.cron_log]
    rows = [(shell.login_time, f"sshd[{pid}]: Accepted password for {account} from {shell.client_ip} port {shell.client_port} ssh2"),
            (shell.login_time, f"sshd[{pid}]: pam_unix(sshd:session): session opened for user {account} by (uid=0)"),
            (shell.login_time, f"systemd-logind[{logind.pid if logind else 628}]: New session 214 of user {account}.")]
    for when, number, user in jobs:
        job = f"CRON[{number}]: pam_unix(cron:session): session"
        rows += [(when, f"{job} opened for user {user} by (uid=0)"), (when, f"{job} closed for user {user}")]
    rows += old_logs.knocks(identity, max(_rotated(identity, shell.login_time, True), identity.boot_time + 60), shell.login_time)
    return old_logs.dated(identity, rows)


def requests(shell: "ShellState") -> str:
    """The web server's ``access.log``, with what this visitor asked for."""
    return "".join(line for _when, line in webroot.access_log(shell.place or shell.client_ip))


def huge_pages(shell: "ShellState") -> int:
    """How many this visitor has asked for, as a miner does before it starts."""
    asked = bytes(shell.contents.get("/proc/sys/vm/nr_hugepages") or b"").strip()[:9]
    return int(asked) if asked.isdigit() else 0


def own_entries(shell: "ShellState", identity: HostIdentity) -> dict[str, tuple[str, object, str]]:
    """What this session's ``/proc`` adds: path to (kind, content or target, owner)."""
    found: dict[str, tuple[str, object, str]] = {}
    for proc, when in own_processes(shell, identity):
        base = f"/proc/{proc.pid}"
        found[base] = "dir", None, proc.user
        uid = identity.uid_for(proc.user)
        for name, (kind, held) in directory_of(identity, proc, uid, lambda when=when: when).items():
            if not name.startswith("fd/"):
                found[f"{base}/{name}"] = kind, held, proc.user
        found[f"{base}/environ"] = "file", lambda: "LANG=en_US.UTF-8\0", proc.user
        found[f"{base}/cwd"] = "link", shell.cwd if proc.pid == shell.pid else proc.cwd, proc.user
        if proc.exe:
            found[f"{base}/exe"] = "link", _still(shell, proc.exe), proc.user
        for number in (0, 1, 2, *((255,) if proc.name in ("bash", "-bash") else ())):
            found[f"{base}/fd/{number}"] = "link", f"/dev/{proc.tty}" if proc.tty.startswith("pts") else "/dev/null", proc.user
    machine = shell.machine
    connections = [(identity.ip, 22, shell.client_ip, shell.client_port)] if shell.client_ip and ":" not in shell.client_ip else []
    if machine.killed or machine.restarted or connections:
        uids = {"mysqld": 112, "systemd-resolve": 101, "systemd-network": 100}
        found["/proc/self/net/tcp"] = "file", lambda: sockets(machine.listeners(identity), "tcp", uids, False, connections), "root"
        found["/proc/self/net/tcp6"] = "file", lambda: sockets(machine.listeners(identity), "tcp", uids, True), "root"
    own = next((p for p, _w in own_processes(shell, identity) if p.pid == shell.pid), None)
    if own is not None:
        # /proc/self is the program asking; a shell builtin or cat says so.
        asking = Process(shell.pid + 12 + len(shell.history), shell.pid, own.user, "cat", "cat", 8224, 588, tty=shell.seat, stat="R+", exe="/usr/bin/cat")
        for name, (kind, held) in directory_of(identity, asking, identity.uid_for(own.user), time.time).items():
            if name.partition("/")[0] not in ("cmdline", "comm", "cgroup", "cwd", "environ", "exe", "fd", "mounts", "net", "root"):
                found[f"/proc/self/{name}"] = kind, held, own.user
        # Looked at rather than followed, it is ls that looks.
        for name, target in (("cwd", shell.cwd), ("root", "/"), ("exe", "/usr/bin/ls")):
            found[f"/proc/self/{name}"] = "link", target, own.user
    if huge_pages(shell):
        found["/proc/meminfo"] = "file", lambda: hostfacts.meminfo(identity, huge_pages(shell)), "root"
    if machine.modules or machine.unloaded:
        from honeypot.core import kernel_modules

        found["/proc/modules"] = "file", lambda: modules(kernel_modules.loaded(shell)), "root"
    if machine.mounted or machine.unmounted:
        found["/proc/self/mounts"] = "file", lambda: "\n".join(machine.mounts(identity)) + "\n", "root"
    if shell.client_ip:
        found["/var/log/auth.log"] = "file", lambda: logins(shell, identity), "syslog"
        found["/var/log/syslog"] = "file", lambda: journal(shell, identity), "syslog"
    if identity.http_family == "nginx":
        found["/var/log/nginx/access.log"] = "file", lambda: requests(shell), "www-data"
    else:
        found["/var/log/apache2/access.log"] = "file", lambda: requests(shell), "root"
    found["/proc/loadavg"] = "file", lambda: "%.2f %.2f %.2f 1/%d %d\n" % (
        *hostfacts.load_average(identity), 180 + identity.cpu_cores * 12, shell.last_pid + 12), "root"
    found["/proc/self/fd"] = "dir", None, shell.username
    for number in range(4):
        found[f"/proc/self/fd/{number}"] = "link", f"/dev/{shell.tty}" if number < 3 else f"/proc/{shell.front_pid + 12}/fd", shell.username
    if machine.booted:
        found["/proc/uptime"] = "file", lambda: uptime(identity), "root"
        found["/proc/stat"] = "file", lambda: stat(identity), "root"
    if machine.hostname:
        found["/proc/sys/kernel/hostname"] = "file", lambda: machine.hostname + "\n", "root"
    return found
