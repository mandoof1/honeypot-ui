"""The remaining programs that describe or administer the host.

Everything here is derived from the same identity as the older commands, so
``lspci`` shows the hypervisor ``lscpu`` names, ``lsof -i`` the sockets ``ss``
shows and ``blkid`` the UUID that is in ``/etc/fstab``. Two hosts that agree
with themselves in every detail are what a visitor compares; one that
contradicts itself is what they leave.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import posixpath
import random
import re
import struct
from datetime import datetime, timedelta, timezone

from honeypot.core import hostfacts, procfs
from honeypot.core.calc import calculate
from honeypot.core.config import config
from honeypot.core.program_texts import libraries, packages_with, recorded
from honeypot.core.streams import err

#: Names whose servers answer with the address that asked.
_TELLS_MINE = {("myip.opendns.com", "A"), ("o-o.myaddr.l.google.com", "TXT"), ("whoami.cloudflare", "TXT"), ("whoami.akamai.net", "A"),
               ("whoami.ds.akahelp.net", "TXT")}
_QEMU_PCI = (
    ("00:00.0", "Host bridge", "0600", "Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)", "8086:1237"),
    ("00:01.0", "ISA bridge", "0601", "Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]", "8086:7000"),
    ("00:01.1", "IDE interface", "0101", "Intel Corporation 82371SB PIIX3 IDE [Natoma/Triton II]", "8086:7010"),
    ("00:01.2", "USB controller", "0c03", "Intel Corporation 82371SB PIIX3 USB [Natoma/Triton II] (rev 01)", "8086:7020"),
    ("00:01.3", "Bridge", "0680", "Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 03)", "8086:7113"),
    ("00:02.0", "VGA compatible controller", "0300", "Cirrus Logic GD 5446", "1013:00b8"),
    ("00:03.0", "Ethernet controller", "0200", "Red Hat, Inc. Virtio network device", "1af4:1000"),
    ("00:04.0", "SCSI storage controller", "0100", "Red Hat, Inc. Virtio block device", "1af4:1001"),
    ("00:05.0", "Unclassified device [00ff]", "00ff", "Red Hat, Inc. Virtio memory balloon", "1af4:1002"),
)


class HostCommands:
    """Mixin: see the module docstring."""

    def _recorded_text(self, program: str, argument: str = "") -> str:
        found = recorded(program, argument)
        return found[0] if found else ""

    def _usage(self, program: str) -> tuple[str, int]:
        """What the program prints when run with nothing to do."""
        return recorded(program, "") or recorded(program, "--help") or ("", 1)

    def _seeded(self, label: str) -> random.Random:
        return hostfacts.seeded(self.identity, label)

    # -- hardware ----------------------------------------------------------

    def _cmd_lspci(self, args, shell, username, is_root):
        numeric = next((a for a in args if a in ("-n", "-nn")), "")
        out = []
        for slot, kind, code, name, ids in _QEMU_PCI:
            if numeric == "-n":
                out.append(f"{slot} {code}: {ids}")
            elif numeric:
                name, _rev, rest = name.partition(" (rev")
                kind = re.sub(r" \[[0-9a-f]{4}\]$", "", kind)
                out.append(f"{slot} {kind} [{code}]: {name} [{ids}]{' (rev' + rest if rest else ''}")
            else:
                out.append(f"{slot} {kind}: {name}")
        return "\n".join(out) + "\n", 0

    def _cmd_lsusb(self, args, shell, username, is_root):
        return ("Bus 001 Device 002: ID 0627:0001 Adomax Technology Co., Ltd \n"
                "Bus 001 Device 001: ID 1d6b:0001 Linux Foundation 1.1 root hub\n"), 0

    def _dmi(self) -> dict[str, str]:
        product, vendor, _hypervisor = hostfacts.platform_facts(self.identity)
        bios = "SeaBIOS", "1.13.0-1ubuntu1.1", "04/01/2014"
        return {
            "bios-vendor": bios[0], "bios-version": bios[1], "bios-release-date": bios[2],
            "system-manufacturer": vendor, "system-product-name": product,
            "system-version": "pc-i440fx-focal",
            "system-serial-number": "Not Specified", "system-uuid": hostfacts.seeded_uuid(self.identity, "dmi-uuid"),
            "baseboard-manufacturer": "", "baseboard-product-name": "",
            "chassis-manufacturer": vendor, "chassis-type": "Other",
            "processor-manufacturer": vendor, "processor-version": self.identity.cpu_model,
        }

    def _cmd_dmidecode(self, args, shell, username, is_root):
        if not is_root:
            return "# dmidecode 3.2\n" + err("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\n") + (
                "Scanning /dev/mem for entry point.\n" + err("/dev/mem: Permission denied\n")), 1
        facts = self._dmi()
        if "-s" in args or "--string" in args:
            key = args[args.index("-s" if "-s" in args else "--string") + 1:][:1]
            if not key:
                return self._recorded_text("dmidecode", "--help"), 2
            if key[0] not in facts:
                return err(f"Invalid string keyword: {key[0]}\n"), 2
            return facts[key[0]] + "\n" if facts[key[0]] else "", 0
        wanted = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-t", "--type")), "")
        memory = -(-self.identity.mem_kb // (1024 * 1024))
        blocks = [
            ("0", "bios", f"Handle 0x0000, DMI type 0, 24 bytes\nBIOS Information\n\tVendor: {facts['bios-vendor']}\n"
             f"\tVersion: {facts['bios-version']}\n\tRelease Date: {facts['bios-release-date']}\n\tAddress: 0xE8000\n"
             "\tRuntime Size: 96 kB\n\tROM Size: 64 kB\n\tCharacteristics:\n\t\tBIOS characteristics not supported\n"
             "\t\tTargeted content distribution is supported\n\tBIOS Revision: 0.0\n"),
            ("1", "system", f"Handle 0x0100, DMI type 1, 27 bytes\nSystem Information\n\tManufacturer: {facts['system-manufacturer']}\n"
             f"\tProduct Name: {facts['system-product-name']}\n\tVersion: {facts['system-version']}\n"
             f"\tSerial Number: {facts['system-serial-number']}\n\tUUID: {facts['system-uuid']}\n\tWake-up Type: Power Switch\n"
             "\tSKU Number: Not Specified\n\tFamily: Not Specified\n"),
            ("3", "chassis", f"Handle 0x0300, DMI type 3, 21 bytes\nChassis Information\n\tManufacturer: {facts['chassis-manufacturer']}\n"
             "\tType: Other\n\tLock: Not Present\n\tVersion: Not Specified\n\tSerial Number: Not Specified\n"
             "\tAsset Tag: Not Specified\n\tBoot-up State: Safe\n\tPower Supply State: Safe\n\tThermal State: Safe\n"
             "\tSecurity Status: Unknown\n\tOEM Information: 0x00000000\n\tHeight: Unspecified\n\tNumber Of Power Cords: Unspecified\n"
             "\tContained Elements: 0\n"),
            *[("4", "processor", f"Handle 0x04{i:02x}, DMI type 4, 42 bytes\nProcessor Information\n\tSocket Designation: CPU {i}\n"
               f"\tType: Central Processor\n\tFamily: Other\n\tManufacturer: {facts['processor-manufacturer']}\n"
               f"\tVersion: {facts['system-version']}\n\tVoltage: Unknown\n\tExternal Clock: Unknown\n\tMax Speed: 2000 MHz\n"
               "\tCurrent Speed: 2000 MHz\n\tStatus: Populated, Enabled\n\tUpgrade: Other\n\tCore Count: 1\n"
               "\tCore Enabled: 1\n\tThread Count: 1\n\tCharacteristics: None\n")
              for i in range(self.identity.cpu_cores)],
            ("16", "memory", "Handle 0x1000, DMI type 16, 23 bytes\nPhysical Memory Array\n\tLocation: Other\n\tUse: System Memory\n"
             f"\tError Correction Type: Multi-bit ECC\n\tMaximum Capacity: {memory} GB\n\tError Information Handle: Not Provided\n"
             "\tNumber Of Devices: 1\n"),
            ("17", "memory", "Handle 0x1100, DMI type 17, 40 bytes\nMemory Device\n\tArray Handle: 0x1000\n"
             "\tError Information Handle: Not Provided\n\tTotal Width: Unknown\n\tData Width: Unknown\n"
             f"\tSize: {memory * 1024} MB\n\tForm Factor: DIMM\n\tSet: None\n\tLocator: DIMM 0\n\tBank Locator: Not Specified\n"
             f"\tType: RAM\n\tType Detail: Other\n\tSpeed: Unknown\n\tManufacturer: {facts['system-manufacturer']}\n"),
        ]
        shown = [text for number, name, text in blocks if not wanted or wanted in (number, name)]
        return "# dmidecode 3.2\nGetting SMBIOS data from sysfs.\nSMBIOS 2.8 present.\n\n" + "\n".join(shown) + "\n", 0

    def _cmd_lshw(self, args, shell, username, is_root):
        i, facts = self.identity, self._dmi()
        warning = "" if is_root else err("WARNING: you should run this program as super-user.\n")
        disk = i.disk_total_kb // (1024 * 1024)
        memory = -(-i.mem_kb // (1024 * 1024))
        network = "Red Hat, Inc. Virtio network device"
        display = "Cirrus Logic GD 5446"
        wanted = next((args[n + 1] for n, a in enumerate(args[:-1]) if a in ("-C", "-c", "-class")), "")
        rows = [
            ("", "", "system", facts["system-product-name"]), ("/0", "", "bus", "Motherboard"),
            ("/0/0", "", "memory", "96KiB BIOS"), ("/0/400", "", "processor", i.cpu_model),
            ("/0/1000", "", "memory", f"{memory}GiB System Memory"), ("/0/100/2", "", "display", display),
            ("/0/100/3", "", "network", network), ("/0/100/3/0", "eth0", "network", "Ethernet interface"),
            ("/0/100/4/0", "/dev/vda", "disk", f"{disk}GB Virtual I/O device"),
            ("/0/100/4/0/1", "/dev/vda1", "volume", f"{disk}GiB EXT4 volume"),
        ]
        rows = [row for row in rows if not wanted or row[2] == wanted]
        if "-short" in args:
            lines = ["H/W path      Device      Class          Description", "=" * 60]
            lines += [f"{path:<13} {device:<11} {kind:<14} {name}" for path, device, kind, name in rows]
            return warning + "\n".join(line.rstrip() for line in lines) + "\n" + warning.replace(
                "you should", "output may be incomplete or inaccurate, you should"), 0
        out = [] if wanted else [i.hostname, "    description: Computer", f"    product: {facts['system-product-name']}",
                                 f"    vendor: {facts['system-manufacturer']}", "    width: 64 bits",
                                 "    capabilities: smbios-2.8 dmi-2.8 smp vsyscall32"]
        for _path, device, kind, name in rows[0 if wanted else 1:]:
            out += [f"  *-{kind}", f"       description: {name}"] + ([f"       logical name: {device}"] if device else [])
            if kind == "network" and device:
                out.append(f"       serial: {i.mac}")
        return warning + "\n".join(out) + "\n" + warning.replace(
            "you should", "output may be incomplete or inaccurate, you should"), 0

    def _cmd_lsmem(self, args, shell, username, is_root):
        total = -(-self.identity.mem_kb // (1024 * 1024))
        return ("RANGE                                  SIZE  STATE REMOVABLE BLOCK\n"
                f"0x0000000000000000-0x{(total << 30) - 1:016x} {total:>4}G online       yes 0-{total * 8 - 1}\n\n"
                f"Memory block size:       128M\nTotal online memory:     {total:>4}G\nTotal offline memory:      0B\n"), 0

    def _cmd_blkid(self, args, shell, username, is_root):
        line = (f'/dev/vda1: UUID="{hostfacts.root_uuid(self.identity)}" TYPE="ext4" '
                f'PARTUUID="{hostfacts.seeded_uuid(self.identity, "partuuid")}"\n')
        named = [a for a in args if a.startswith("/dev/")]
        return (line, 0) if not named or "/dev/vda1" in named else ("", 2)

    def _cmd_fdisk(self, args, shell, username, is_root):
        if "-l" not in args:
            named = [a for a in args if a.startswith("/dev/")]
            return self._usage("fdisk") if not named else (
                "\nWelcome to fdisk (util-linux 2.34).\nChanges will remain in memory only, until you decide to write them.\n"
                "Be careful before using the write command.\n\n\nCommand (m for help): " + "\n", 1)
        if not is_root:
            return err("fdisk: cannot open /dev/vda: Permission denied\n"), 1
        size = self.identity.disk_total_kb * 1024
        sectors = size // 512
        gib = size / (1 << 30)
        return (f"Disk /dev/vda: {gib:.4g} GiB, {size} bytes, {sectors} sectors\n"
                "Units: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 512 bytes\n"
                "I/O size (minimum/optimal): 512 bytes / 512 bytes\nDisklabel type: gpt\n"
                f"Disk identifier: {hostfacts.seeded_uuid(self.identity, 'disk-id').upper()}\n\n"
                "Device     Start" + "End".rjust(len(str(sectors)) + 1) + "Sectors".rjust(len(str(sectors)) + 1) + " Size Type\n"
                f"/dev/vda1   2048 {sectors - 34} {sectors - 2081} {gib:.3g}G Linux filesystem\n"), 0

    _cmd_sfdisk = _cmd_fdisk

    def _cmd_swapon(self, args, shell, username, is_root):
        if not args or args[0] in ("-s", "--show", "--summary"):
            if not self.identity.swap_kb:
                return "", 0
            used = max(0, hostfacts.memory(self.identity).swap_used)
            if args[:1] == ["-s"] or args[:1] == ["--summary"]:
                return (f"Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n/swap.img                              \tfile    \t"
                        f"{self.identity.swap_kb}\t{used}\t-2\n"), 0
            return f"NAME      TYPE SIZE USED PRIO\n/swap.img file {round(self.identity.swap_kb / (1 << 20))}G {used // 1024}M   -2\n", 0
        return ("", 0) if is_root else (err(f"swapon: {args[-1]}: swapon failed: Operation not permitted\n"), 255)

    def _cmd_swapoff(self, args, shell, username, is_root):
        if not args:
            return self._usage("swapoff")
        return ("", 0) if is_root else (err("swapoff: Not superuser.\n"), 1)

    def _cmd_losetup(self, args, shell, username, is_root):
        return "", 0

    def _cmd_vmstat(self, args, shell, username, is_root):
        memory = hostfacts.memory(self.identity)
        rows = min(next((int(a) for a in reversed(args) if a.isdecimal() and len(a) < 4), 1), 5) if len(
            [a for a in args if a.isdecimal()]) > 1 else 1
        used = memory.swap_used
        out = ("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
               " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n")
        for row in range(rows):
            first = (4, 11, 21, 40, 1, 0, 99) if not row else (0, random.randint(0, 24), random.randint(40, 90),
                                                               random.randint(80, 160), 0, 0, 100)
            bi, bo, interrupts, switches, us, sy, idle = first
            out += (f" {0 if row else 1:1d}  0 {used:6d} {memory.free:6d} {memory.buffers:6d} {memory.cached:6d}    0    0 "
                    f"{bi:5d} {bo:5d} {interrupts:4d} {switches:4d} {us:2d} {sy:2d} {idle:2d}  0  0\n")
        return out, 0

    # -- the clock, logins, processes ---------------------------------------

    def _cmd_loginctl(self, args, shell, username, is_root):
        name = "root" if is_root else (username or "user")
        account = next((a for a in self._accounts() if a[0] == name), None)
        uid = 0 if name == "root" else account[1] if account else 1000
        number = self._seeded("logind").randint(200, 900)
        if args[:1] == ["list-users"]:
            return f"UID USER\n{uid:3d} {name}\n\n1 users listed.\n", 0
        return f"SESSION  UID USER SEAT TTY  \n{number:7d} {uid:4d} {name:<4}      {shell.tty}\n\n1 sessions listed.\n", 0

    def _cmd_lastlog(self, args, shell, username, is_root):
        out = ["Username         Port     From             Latest"]
        zone = self._tz()
        me = "root" if is_root else (username or "user")
        wanted = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-u", "--user")), "")
        for entry in hostfacts.passwd(self.identity).splitlines():
            name = entry.split(":", 1)[0]
            if wanted and name != wanted:
                continue
            if name == me:
                moment = datetime.fromtimestamp(shell.login_time, zone)
                out.append(f"{name:<16} {shell.tty:<8} {self._login_origin(shell)[:16]:<16} {moment:%a %b %e %H:%M:%S %z %Y}")
            else:
                out.append(f"{name:<43}**Never logged in**")
        return "\n".join(out) + "\n", 0

    def _cmd_pwdx(self, args, shell, username, is_root):
        if not args:
            return self._usage("pwdx")
        out = []
        known = {p.pid: p for p in self._processes()}
        for arg in args[:32]:
            if not arg.isdecimal():
                return err(f"pwdx: invalid process id: {arg}\n"), 1
            process = known.get(int(arg))
            if process is None and int(arg) != shell.pid:
                out.append(err(f"{arg}: No such process\n"))
            elif process is not None and not is_root:
                out.append(err(f"{arg}: Permission denied\n"))
            else:
                out.append(f"{arg}: {shell.cwd if process is None else '/'}\n")
        return "".join(out), 0

    def _cmd_lsof(self, args, shell, username, is_root):
        network = any(a.startswith("-i") for a in args)
        port = next((a.rsplit(":", 1)[1] for a in args if a.startswith(("-i:", "-iTCP:", "-iUDP:"))), "")
        port = port or next((a[1:] for a in args if re.fullmatch(r":\d+", a)), "")
        named = [a for a in args if a.startswith("/")]
        rows = []
        processes = {p.pid: p for p in self._processes()}
        for index, listener in enumerate(self._listeners() if network and is_root else []):
            if port and str(listener.port) != port:
                continue
            process = processes.get(listener.pid)
            six = ":" in listener.address
            address = {"0.0.0.0": "*", "::": "*"}.get(listener.address, listener.address)
            state = " (LISTEN)" if listener.proto == "tcp" else ""
            rows.append(f"{listener.program[:9]:<9} {listener.pid:>5} {(process.user if process else 'root')[:15]:>15} "
                        f"{3 + index % 4:>4}u  IPv{6 if six else 4} {21000 + index * 137:>6}      0t0  {listener.proto.upper()} "
                        f"{address}:{listener.port}{state}")
        if network:
            head = "COMMAND     PID            USER   FD   TYPE DEVICE SIZE/OFF NODE NAME"
            return ("\n".join([head] + rows) + "\n", 0) if rows else ("", 1)
        wanted = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-p"), "")
        wanted = wanted or next((a[2:] for a in args if re.fullmatch(r"-p\d+", a)), "")
        if wanted:
            table = [p for p in self._all_processes(shell, username, is_root, "lsof") if str(p.pid) in wanted.split(",")]
            return self._open_files(table, shell) if table else ("", 1)
        if named:
            return "", 1
        head = "COMMAND     PID   TID TASKCMD               USER   FD      TYPE             DEVICE SIZE/OFF       NODE NAME"
        body = []
        for process in processes.values():
            for kind, node, name in (("cwd", "DIR", "/"), ("rtd", "DIR", "/")):
                body.append(f"{process.name[:9]:<9} {process.pid:>5} {'':<26}{process.user[:8]:>8}  {kind} {node:>9}              252,1     4096          2 {name}")
        return "\n".join([head] + body[:400]) + "\n", 0

    def _open_files(self, table, shell) -> tuple[str, int]:
        """``lsof -p``: the program, its library and its terminal."""
        rows = [("COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME")]
        for process in table:
            path = procfs.executable(process)
            entry, terminal = self.fs.lookup(path), process.tty.startswith("pts")
            library = "/usr/lib/x86_64-linux-gnu/libc-2.31.so"
            where = shell.cwd if process.pid == shell.front_pid else process.cwd
            files = [("cwd", "DIR", "252,1", 4096, 131074, where), ("rtd", "DIR", "252,1", 4096, 2, "/"),
                     ("txt", "REG", "252,1", entry.size if entry else 1183448, 1318, path), ("mem", "REG", "252,1", 2029592, 3672, library)]
            files += [(f"{n}u", "CHR", "136,0" if terminal else "1,3", "0t0", 3 if terminal else 6, f"/dev/{shell.tty}" if terminal else "/dev/null")
                      for n in ((0, 1, 2, 255) if process.name == "bash" else (0, 1, 2))]
            rows += [(process.name[:9], str(process.pid), process.user, *(str(cell) for cell in row)) for row in files]
        widths = [max(len(row[n]) for row in rows) for n in range(8)]
        return "".join(" ".join(row[n].ljust(max(9, widths[n])) if n == 0 else row[n].rjust(widths[n]) for n in range(8)) + f" {row[8]}\n"
                       for row in rows), 0

    def _cmd_fuser(self, args, shell, username, is_root):
        """Who has a port open; ``-k`` is how one bot clears another off it."""
        flags, values, operands = self._split_flags(args, "nN")
        space, out, found = values.get("n", ""), "", False
        kill = "k" in flags or "--kill" in args
        for name in operands[:16]:
            port, _slash, proto = name.partition("/")
            proto = proto or space
            if not port.isdecimal() or proto not in ("tcp", "udp"):
                if not self.fs.exists(self._path(name)) and not space:
                    out += err(f"Specified filename {name} does not exist.\n")
                continue
            programs = {s.program for s in self._listeners() if s.port == int(port) and s.proto == proto and s.pid} if is_root else set()
            pids = sorted(p.pid for p in self._processes() if p.name in programs)
            if port == "22" and is_root:
                pids.append(shell.pid - 2)
            if not pids:
                continue
            found = True
            out += err(f"{name + ':':<20}") + "".join(f" {pid:5d}" for pid in pids) + err("\n")
            if kill:
                self._kill(shell, is_root, [p for p in self._all_processes(shell, username, is_root, "fuser") if p.pid in pids and p.pid != shell.pid - 2], 9)
        return out, 0 if found else 1

    def _cmd_pstree(self, args, shell, username, is_root):
        table = [p for p in self._processes() if not p.kernel and p.pid != 1]
        numbered = any("p" in a for a in args if a.startswith("-"))
        groups: dict[str, list] = {}
        for process in table:
            if process.ppid == 1:
                groups.setdefault(process.name, []).append(process)
        lines = []
        for name in sorted(groups):
            process = groups[name][0]
            children = [p for p in table if p.ppid == process.pid]
            label = f"{len(groups[name])}*[{name}]" if len(groups[name]) > 1 and not numbered else name
            label += f"({process.pid})" if numbered else ""
            if name == "sshd":
                me = f"sshd───{'bash' if self.voice.name.lstrip('-') == 'bash' else self.voice.name}───pstree"
                label += "───" + me
            elif children:
                label += f"───{len(children)}*[{children[0].name}]" if len(children) > 1 else f"───{children[0].name}"
            lines.append(label)
        root = "systemd(1)" if numbered else "systemd"
        out = []
        for index, label in enumerate(lines):
            joint = "─┬─" if index == 0 else " └─" if index == len(lines) - 1 else " ├─"
            out.append((root if index == 0 else " " * len(root)) + joint + label)
        return "\n".join(out) + "\n", 0

    # -- network -------------------------------------------------------------

    def _cmd_arp(self, args, shell, username, is_root):
        i = self.identity
        mac = hostfacts.gateway_mac(i)
        if any(a.startswith("-") and "a" in a for a in args):
            return f"_gateway ({i.gateway}) at {mac} [ether] on {self._interface()}\n", 0
        name = i.gateway if any("n" in a for a in args) else "_gateway"
        return ("Address                  HWtype  HWaddress           Flags Mask            Iface\n"
                f"{name:<24} ether   {mac}   C                     {self._interface()}\n"), 0

    def _interface(self) -> str:
        return "eth0"

    def _cmd_ethtool(self, args, shell, username, is_root):
        named = [a for a in args if not a.startswith("-")]
        if not named:
            return self._usage("ethtool")
        if named[0] != self._interface():
            return f"Settings for {named[0]}:\n" + err("Cannot get device settings: No such device\n") + "No data available\n", 75
        if "-i" in args:
            return ("driver: virtio_net\nversion: 1.0.0\nfirmware-version: \nexpansion-rom-version: \nbus-info: 0000:00:03.0\n"
                    "supports-statistics: yes\nsupports-test: no\nsupports-eeprom-access: no\nsupports-register-dump: no\n"
                    "supports-priv-flags: no\n"), 0
        return (f"Settings for {named[0]}:\n\tSupported ports: [ ]\n\tSupported link modes:   Not reported\n"
                "\tSupported pause frame use: No\n\tSupports auto-negotiation: No\n\tSupported FEC modes: Not reported\n"
                "\tAdvertised link modes:  Not reported\n\tAdvertised pause frame use: No\n\tAdvertised auto-negotiation: No\n"
                "\tAdvertised FEC modes: Not reported\n\tSpeed: Unknown!\n\tDuplex: Unknown! (255)\n\tPort: Other\n\tPHYAD: 0\n"
                "\tTransceiver: internal\n\tAuto-negotiation: off\n\tLink detected: yes\n"), 0

    def _cmd_dig(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith(("-", "+", "@"))
                 and a.upper() not in ("A", "AAAA", "MX", "TXT", "NS", "ANY", "CNAME", "SOA", "PTR", "IN")]
        name = names[0][:253] if names else "."
        address = self._resolve_host(name) if names else ""
        kind = next((a.upper() for a in args if a.upper() in ("AAAA", "MX", "TXT", "NS", "ANY", "CNAME", "SOA", "PTR")), "A")
        if (name.lower().rstrip("."), kind) in _TELLS_MINE:
            # Servers that answer with whoever asks. Without the address the
            # sensor is reached at, no answer is better than a wrong one.
            if not config.ftp_pasv_address:
                head = "" if "+short" in args else f"\n; <<>> DiG 9.16.1-Ubuntu <<>> {' '.join(args)}\n;; global options: +cmd\n"
                return head + ";; connection timed out; no servers could be reached\n", 9
            address = config.ftp_pasv_address if kind == "A" else f'"{config.ftp_pasv_address}"'
        if "+short" in args:
            return f"{address}\n" if address else "", 0
        identifier = random.randint(1000, 65000)
        now = datetime.now(self._tz())
        return (f"\n; <<>> DiG 9.16.1-Ubuntu <<>> {' '.join(args)}\n;; global options: +cmd\n;; Got answer:\n"
                f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: {identifier}\n"
                f";; flags: qr rd ra; QUERY: 1, ANSWER: {1 if address else 0}, AUTHORITY: 0, ADDITIONAL: 1\n\n"
                ";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n"
                f";{name.rstrip('.') + '.':<30}IN\t{kind}\n\n"
                + (f";; ANSWER SECTION:\n{name.rstrip('.') + '.':<23} {random.randint(20, 300)}\tIN\t{kind}\t{address}\n\n" if address else "")
                + f";; Query time: {random.randint(3, 40)} msec\n;; SERVER: 127.0.0.53#53(127.0.0.53)\n"
                f";; WHEN: {now:%a %b %d %H:%M:%S %Z %Y}\n;; MSG SIZE  rcvd: {len(name) + 44}\n\n"), 0

    def _cmd_traceroute(self, args, shell, username, is_root):
        named = [a for a in args if not a.startswith("-")]
        if not named:
            return err("Usage: traceroute [ -46dFITnreAUDV ] [ -f first_ttl ] [ -m max_ttl ] host [ packetlen ]\n"), 2
        address = self._resolve_host(named[0][:253])
        rows = [f"traceroute to {named[0][:253]} ({address}), 30 hops max, 60 byte packets",
                f" 1  _gateway ({self.identity.gateway})  0.412 ms  0.377 ms  0.351 ms"]
        return "\n".join(rows + [f"{hop:2d}  * * *" for hop in range(2, 31)]) + "\n", 0

    def _cmd_tracepath(self, args, shell, username, is_root):
        if not [a for a in args if not a.startswith("-")]:
            return self._usage("tracepath")
        rows = [" 1?: [LOCALHOST]                      pmtu 1500", " 1:  _gateway                                              0.421ms "]
        return "\n".join(rows + [f"{hop:2d}:  no reply" for hop in range(2, 31)]
                         + ["     Too many hops: pmtu 1500", "     Resume: pmtu 1500 "]) + "\n", 0

    def _cmd_rsync(self, args, shell, username, is_root):
        operands = [a for a in args if not a.startswith("-")]
        if not operands:
            return self._usage("rsync")
        remote = next((a for a in operands if ":" in a), None)
        if remote is None:
            if len(operands) > 1:
                return self._cmd_cp(["-r", *operands], shell, username, is_root)
            return "", 0
        host = remote.replace("rsync://", "").split(":", 1)[0].split("/", 1)[0].rsplit("@", 1)[-1][:253]
        return err(f"ssh: connect to host {host} port 22: Connection timed out\n"
                   "rsync: connection unexpectedly closed (0 bytes received so far) [Receiver]\n"
                   "rsync error: unexplained error (code 255) at io.c(235) [Receiver=3.1.3]\n"), 255

    def _cmd_tcpdump(self, args, shell, username, is_root):
        if not is_root:
            return err(f"tcpdump: {self._interface()}: You don't have permission to capture on that device\n(socket: Operation not permitted)\n"), 1
        return err("tcpdump: verbose output suppressed, use -v or -vv for full protocol decode\n"
                   f"listening on {self._interface()}, link-type EN10MB (Ethernet), capture size 262144 bytes\n"
                   "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n"), 0

    # -- keys ------------------------------------------------------------------

    def _cmd_ssh_keygen(self, args, shell, username, is_root):
        flags, values, _operands = self._split_flags(args, "tfNbCPERF")
        me = "root" if is_root else (username or "user")
        kind = values.get("t", "rsa")
        if "l" in flags:
            name = values.get("f") or f"{shell.home}/.ssh/id_rsa.pub"
            text, error = self._open("ssh-keygen", name)
            if error:
                return err(f"ssh-keygen: {name}: {error.rsplit(': ', 1)[1]}\n"), 255
            parts = text.split()
            if len(parts) < 2:
                return err(f"{name} is not a public key file.\n"), 255
            return f"{self._fingerprint(parts[1])} {' '.join(parts[2:]) or 'no comment'} ({parts[0][4:].upper()})\n", 0
        path = self._path(values.get("f") or f"{shell.home}/.ssh/id_{kind}")
        shown = values.get("f") or path
        if kind not in ("rsa", "ed25519", "ecdsa", "dsa"):
            return err(f"unknown key type {kind}\n"), 255
        quiet = "q" in flags
        if self.fs.exists(path):
            return ("" if quiet else f"Generating public/private {kind} key pair.\n") + f"{shown} already exists.\nOverwrite (y/n)? \n", 1
        if not self.fs.is_dir(posixpath.dirname(path)):
            if values.get("f"):
                return (f"Generating public/private {kind} key pair.\n" + err(
                    f"Saving key \"{shown}\" failed: No such file or directory\n")), 1
            self._cmd_mkdir(["-p", posixpath.dirname(path)], shell, username, is_root)
        name = {"rsa": "ssh-rsa", "ed25519": "ssh-ed25519", "ecdsa": "ecdsa-sha2-nistp256", "dsa": "ssh-dss"}[kind]
        body = {"rsa": b"\0\0\0\x03\x01\0\x01" + struct.pack(">I", 385) + b"\0" + bytes([random.randint(160, 255)]) + random.randbytes(383),
                "ed25519": struct.pack(">I", 32) + random.randbytes(32)}.get(kind, struct.pack(">I", 65) + b"\x04" + random.randbytes(64))
        public = base64.b64encode(struct.pack(">I", len(name)) + name.encode() + body).decode()
        comment = values.get("C", f"{me}@{self.identity.hostname}")
        secret = base64.b64encode(b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none\0\0\0\0\0\0\0\x01"
                                  + random.randbytes({"rsa": 1800, "ed25519": 220}.get(kind, 340))).decode()
        private = "\n".join(["-----BEGIN OPENSSH PRIVATE KEY-----", *[secret[i:i + 70] for i in range(0, len(secret), 70)],
                             "-----END OPENSSH PRIVATE KEY-----", ""])
        from honeypot.core.shell_state import OWN_OUTPUT

        shell.write_content(path, private.encode(), False, OWN_OUTPUT)
        shell.write_content(path + ".pub", f"{name} {public} {comment}\n".encode(), False, OWN_OUTPUT)
        if quiet:
            return "", 0
        label = {"rsa": "RSA 3072", "ed25519": "ED25519 256", "ecdsa": "ECDSA 256", "dsa": "DSA 1024"}[kind]
        return (f"Generating public/private {kind} key pair.\n"
                f"Your identification has been saved in {shown}\nYour public key has been saved in {shown}.pub\n"
                f"The key fingerprint is:\n{self._fingerprint(public).split(' ', 1)[1]} {comment}\n"
                f"The key's randomart image is:\n{self._randomart(public, label)}"), 0

    @staticmethod
    def _fingerprint(encoded: str) -> str:
        try:
            blob = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
        except ValueError:
            blob = encoded.encode("utf-8", "replace")
        size = {"ssh-ed25519": 256, "ecdsa-sha2-nistp256": 256}.get(blob[4:4 + blob[3]].decode("latin-1") if len(blob) > 4 else "", 3072)
        if blob[4:11] == b"ssh-rsa":
            size = max(1024, (len(blob) - 23) * 8)
        return f"{size} SHA256:{base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')}"

    @staticmethod
    def _randomart(encoded: str, label: str) -> str:
        """OpenSSH's drunken bishop, over the key's own fingerprint."""
        board, x, y = [[0] * 17 for _row in range(9)], 8, 4
        for byte in hashlib.sha256(base64.b64decode(encoded)).digest():
            for shift in (0, 2, 4, 6):
                move = byte >> shift & 3
                x = max(0, min(16, x + (1 if move & 1 else -1)))
                y = max(0, min(8, y + (1 if move & 2 else -1)))
                board[y][x] += 1
        symbols = " .o+=*BOX@%&#/^SE"
        rows = [[symbols[min(count, 14)] for count in row] for row in board]
        rows[4][8], rows[y][x] = "S", "E"
        top = f"[{label}]".center(17, "-")
        return "\n".join([f"+{top}+", *["|" + "".join(row) + "|" for row in rows], f"+{'[SHA256]'.center(17, '-')}+"]) + "\n"

    def _cmd_ssh_agent(self, args, shell, username, is_root):
        if "-k" in args:
            return err("SSH_AGENT_PID not set, cannot kill agent\n"), 1
        pid = shell.pid + random.randint(20, 90)
        folder = "".join(random.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=12))
        return (f"SSH_AUTH_SOCK=/tmp/ssh-{folder}/agent.{pid - 1}; export SSH_AUTH_SOCK;\n"
                f"SSH_AGENT_PID={pid}; export SSH_AGENT_PID;\necho Agent pid {pid};\n"), 0

    def _cmd_ssh_add(self, args, shell, username, is_root):
        if "SSH_AUTH_SOCK" not in shell.env:
            return err("Could not open a connection to your authentication agent.\n"), 2
        return "The agent has no identities.\n" if "-l" in args else "", 1 if "-l" in args else 0

    # -- sessions and jobs -------------------------------------------------------

    def _cmd_screen(self, args, shell, username, is_root):
        user = "root" if is_root else (username or "user")
        if args[:1] in (["-v"], ["--version"]):
            return "Screen version 4.08.00 (GNU) 05-Feb-20\n", 0
        if any(a.startswith(("-ls", "-list", "-wipe")) for a in args):
            running = [(pid, name) for pid, name in shell.sessions if name is not None]
            if not running:
                return f"No Sockets found in /run/screen/S-{user}.\n\n", 1
            now = datetime.now(self._tz())
            rows = "".join(f"\t{pid}.{name}\t({now:%m/%d/%y %H:%M:%S})\t(Detached)\n" for pid, name in running)
            word = "There is a screen on" if len(running) == 1 else "There are screens on"
            return f"{word}:\n{rows}{len(running)} Socket{'s' if len(running) > 1 else ''} in /run/screen/S-{user}.\n", 0
        named = next((args[i + 1] for i, a in enumerate(args[:-1]) if a.startswith("-") and a.endswith("S")), None)
        if "quit" in args or "kill" in args:
            if not shell.sessions:
                return "No screen session found.\n", 1
            shell.sessions[:] = [s for s in shell.sessions if named is not None and s[1] != named]
            return "", 0
        if any(re.fullmatch(r"-d?m[dS]*|-dmS?", a) for a in args):
            if len(shell.sessions) < 16:
                shell.sessions.append((shell.pid + random.randint(30, 900), named or f"pts-0.{self.identity.hostname}"))
            return "", 0
        if any(a in ("-r", "-x", "-R", "-rd", "-dr") for a in args):
            return "There is no screen to be resumed.\n", 1
        return ("", 0) if self.terminal else (err("Must be connected to a terminal.\n"), 1)

    def _cmd_tmux(self, args, shell, username, is_root):
        verb = next((a for a in args if not a.startswith("-")), "")
        uid = 0 if is_root else 1000
        if args[:1] == ["-V"]:
            return "tmux 3.0a\n", 0
        if verb in ("new", "new-session", "new-s") and "-d" in args:
            named = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-s"), str(len(shell.sessions)))
            if len(shell.sessions) < 16:
                shell.sessions.append((0, named))
            return "", 0
        if verb in ("ls", "list-sessions") and shell.sessions:
            now = datetime.now(self._tz())
            return "".join(f"{name}: 1 windows (created {now:%a %b %e %H:%M:%S %Y})\n" for _pid, name in shell.sessions), 0
        if verb or not self.terminal:
            if not verb:
                return err("open terminal failed: not a terminal\n"), 1
            return err(f"error connecting to /tmp//tmux-{uid}/default (No such file or directory)\n"), 1
        return "", 0

    def _cmd_at(self, args, shell, username, is_root):
        when = [a for a in args if not a.startswith("-")]
        if "-l" in args:
            return "", 0
        if not when:
            return self._usage("at")
        moment = datetime.now(self._tz()) + timedelta(minutes=1)
        number = self._seeded("at-jobs").randint(2, 30)
        return err(f"warning: commands will be executed using /bin/sh\njob {number} at {moment:%a %b %e %H:%M:00 %Y}\n"), 0

    def _cmd_atq(self, args, shell, username, is_root):
        return "", 0

    _cmd_atrm = _cmd_atq

    # -- settings ----------------------------------------------------------------

    def _cmd_locale(self, args, shell, username, is_root):
        if "-a" in args:
            return "C\nC.UTF-8\nPOSIX\nen_US.utf8\n", 0
        names = "CTYPE NUMERIC TIME COLLATE MONETARY MESSAGES PAPER NAME ADDRESS TELEPHONE MEASUREMENT IDENTIFICATION".split()
        env = self._env(shell, username, is_root)
        lang = env.get("LANG", "en_US.UTF-8")
        return f"LANG={lang}\nLANGUAGE=\n" + "".join(f'LC_{n}="{lang}"\n' for n in names) + "LC_ALL=\n", 0

    def _cmd_getconf(self, args, shell, username, is_root):
        values = {
            "LONG_BIT": "64", "PAGESIZE": "4096", "PAGE_SIZE": "4096", "WORD_BIT": "32", "ARG_MAX": "2097152",
            "_NPROCESSORS_ONLN": str(self.identity.cpu_cores), "_NPROCESSORS_CONF": str(self.identity.cpu_cores),
            "_PHYS_PAGES": str(self.identity.mem_kb // 4), "CLK_TCK": "100", "OPEN_MAX": "1024", "NAME_MAX": "255",
            "PATH_MAX": "4096", "GNU_LIBC_VERSION": "glibc 2.31", "HOST_NAME_MAX": "64", "CHILD_MAX": "63703",
            "PATH": "/bin:/usr/bin", "INT_MAX": "2147483647",
        }
        named = [a for a in args if not a.startswith("-") and a != "/"]
        if not named and "-a" not in args:
            return self._usage("getconf")
        if "-a" in args:
            return "".join(f"{name:<34} {value}\n" for name, value in sorted(values.items())), 0
        if named[0] not in values:
            return err(f"getconf: Unrecognized variable `{named[0]}'\n"), 2
        return values[named[0]] + "\n", 0

    def _cmd_hostid(self, args, shell, username, is_root):
        return "007f0101\n", 0

    def _cmd_systemd_detect_virt(self, args, shell, username, is_root):
        kind = "none" if "-c" in args or "--container" in args else hostfacts.platform_facts(self.identity)[2].lower()
        quiet = "-q" in args or "--quiet" in args
        return "" if quiet else kind + "\n", 1 if kind == "none" else 0

    def _cmd_lsattr(self, args, shell, username, is_root):
        flags, _values, operands = self._split_flags(args)
        out, status = [], 0

        def row(path: str, name: str) -> str:
            marks = ("i" if path in shell.immutable else "-") + ("a" if path in shell.append_only else "-")
            return f"----{marks}--------e----- {name}\n"

        for name in operands or ["."]:
            path = self._path(name)
            entry = self.fs.lookup(path)
            if entry is None:
                out.append(err(f"lsattr: No such file or directory while trying to stat {name}\n"))
                status = 1
            elif entry.kind == "dir" and "d" not in flags:
                out += [row(posixpath.join(path, child), posixpath.join(name, child))
                        for child, _entry in self.fs.listdir(path)[:500] if "a" in flags or not child.startswith(".")]
            else:
                out.append(row(path, name))
        return "".join(out), status

    def _cmd_chsh(self, args, shell, username, is_root):
        if "-l" in args or "--list-shells" in args:
            return err("chsh: invalid option -- 'l'\nUsage: chsh [options] [LOGIN]\n\nOptions:\n  -h, --help                    display this help message and exit\n"
                       "  -R, --root CHROOT_DIR         directory to chroot into\n  -s, --shell SHELL             new login shell for the user account\n\n"), 2
        _flags, values, names = self._split_flags([re.sub(r"^--shell(=|$)", "-s", a) for a in args], "sR")
        me = "root" if is_root else username or "user"
        name = names[0] if names else me
        if self._account(name) is None:
            return err(f"chsh: user '{name}' does not exist\n"), 1
        if not is_root and name != me:
            return err(f"chsh: You may not change the shell for '{name}'.\n"), 1
        if not is_root and "chsh" not in shell.proven:
            return err("Password: chsh: PAM: Authentication failure\n"), 1
        chosen = values.get("s")
        if chosen is None:
            lines = (self._stdin_text() or "").splitlines()
            asked = self.chsh_question(name)
            chosen = lines[0] if lines else ""
            return asked + self._new_shell(name, chosen, is_root)[0], 0
        return self._new_shell(name, chosen, is_root)

    def chsh_question(self, name: str) -> str:
        now = (self._account(name) or [""] * 7)[6]
        return (f"Changing the login shell for {name}\nEnter the new value, or press ENTER for the default\n"
                f"\tLogin Shell [{now}]: ")

    def _new_shell(self, name: str, chosen: str, is_root: bool):
        if not chosen:
            return "", 0
        warning = ""
        if not chosen.startswith("/") or not self.fs.exists(self._path(chosen)):
            if not is_root:
                return err(f"chsh: {chosen} is an invalid shell\n"), 1
            warning = err(f"chsh: Warning: {chosen} does not exist\n")
        self.set_login_shell(name, chosen[:256].replace(":", ""))
        return warning, 0

    def _cmd_renice(self, args, shell, username, is_root):
        numbers = [a for a in args if re.fullmatch(r"-?\d+", a)]
        if len(numbers) < 2:
            return self._usage("renice")
        return "".join(f"{pid} (process ID) old priority 0, new priority {numbers[0]}\n" for pid in numbers[1:9]), 0

    def _cmd_bc(self, args, shell, username, is_root):
        files = [a for a in args if not a.startswith("-")]
        texts = []
        for name in files:
            data = self.fs.read(self._path(name))
            if data is None:
                return err(f"File {name} is unavailable.\n"), 1
            texts.append(data.decode("utf-8", "replace"))
        texts.append((self.stdin or b"").decode("utf-8", "replace"))
        out, errors = calculate("\n".join(texts), "-l" in args or "--mathlib" in args)
        # Its output waits in a buffer; its complaints do not.
        return err(errors) + out, 0

    def _cmd_ldd(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return err("ldd: missing file arguments\nTry `ldd --help' for more information.\n"), 1
        out, status = [], 0
        for name in names[:64]:
            path = self._path(name)
            entry = self.fs.lookup(path)
            if len(names) > 1:
                out.append(f"{name}:\n")
            if entry is None:
                out.append(err(f"ldd: {'./' if '/' not in name else ''}{name}: No such file or directory\n"))
                status = 1
                continue
            if entry.kind == "dir":
                out.append(err(f"ldd: {name}: not regular file\n"))
                status = 1
                continue
            found = libraries(self.fs.through_links(path))
            if found is None:
                out.append("\tnot a dynamic executable\n")
                status = 1
                continue
            at = random.randrange(0x7F0000000, 0x7FFFFFFFF) << 12
            for library in found:
                out.append(f"\t{library} (0x{at:016x})\n")
                at -= random.randrange(5, 0x200) << 12
        return "".join(out), status

    def _cmd_ncal(self, args, shell, username, is_root):
        if "-b" in args or len([a for a in args if not a.startswith("-")]) > 0:
            return self._cmd_cal(args, shell, username, is_root)
        today = datetime.now(self._tz())
        weeks = calendar.Calendar(6).monthdayscalendar(today.year, today.month)
        rows = [f"    {calendar.month_name[today.month]} {today.year}".ljust(22)]
        for index, day in enumerate(("Su", "Mo", "Tu", "We", "Th", "Fr", "Sa")):
            rows.append(day + "".join(f"{week[index] or '':>3}" for week in weeks).ljust(18))
        return "\n".join(rows) + "\n", 0

    def _cmd_cal(self, args, shell, username, is_root):
        today = datetime.now(self._tz())
        words = [a for a in args if not a.startswith("-")]
        year, month = today.year, today.month
        if words:
            if not words[-1].isdecimal() or not 1 <= int(words[-1][:5]) <= 9999:
                return err(f"cal: not a valid year {words[-1][:64]}\n"), 64
            year = int(words[-1][:5])
        if len(words) > 1:
            names = [n.lower() for n in calendar.month_name]
            month = int(words[0][:4]) if words[0].isdecimal() else next(
                (i for i, n in enumerate(names) if n and len(words[0]) > 2 and n.startswith(words[0].lower())), 0)
            if not 1 <= month <= 12:
                return err(f"cal: {words[0][:64]} is neither a month number (1..12) nor a name\n"), 64

        def one(y: int, m: int, titled: bool) -> list[str]:
            title = f"{calendar.month_name[m]} {y}" if titled else calendar.month_name[m]
            rows = [f"{title:^20}  ", "Su Mo Tu We Th Fr Sa  "]
            for week in calendar.Calendar(6).monthdayscalendar(y, m):
                rows.append("".join(f"{day or '':>2} " for day in week) + " ")
            return rows + [" " * 22] * (8 - len(rows))

        if len(words) == 1 or "-y" in args:
            out = [f"{year:>32}\n"]
            for first in range(1, 13, 3):
                block = [one(year, m, False) for m in range(first, first + 3)]
                out += ["".join(row) + "\n" for row in zip(*block)] + (["\n"] if first < 10 else [])
            return "".join(out), 0
        if "-3" in args:
            months = [((year * 12 + month - 1 + by) // 12, (year * 12 + month - 1 + by) % 12 + 1) for by in (-1, 0, 1)]
            return "".join("".join(row) + "\n" for row in zip(*(one(y, m, True) for y, m in months))), 0
        rows = one(year, month, True)
        if self.terminal and (year, month) == (today.year, today.month) and "-h" not in args:
            mark = "".join(f"_\b{digit}" for digit in str(today.day))
            rows[2:] = [re.sub(rf"(?<!\d){today.day}(?!\d)", lambda _m: mark, row, count=1) for row in rows[2:]]
        return "\n".join(rows) + "\n", 0

    def _cmd_strace(self, args, shell, username, is_root):
        """Refused, as ``kernel.yama.ptrace_scope = 3`` refuses everybody."""
        _flags, values, operands = self._split_flags(args, "abeEIoOpPsSuUX")
        if not operands and "p" not in values:
            return err("strace: must have PROG [ARGS] or -p PID\nTry 'strace -h' for more information.\n"), 1
        said = "strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted\n"
        number = shell.fork()
        if "p" in values:
            if not self._runs(values["p"], shell):
                return err(f"{said}strace: attach: ptrace(PTRACE_SEIZE, {values['p']}): No such process\n"), 1
            return err(f"{said}strace: Could not attach to process. If your uid matches the uid of the target process, check the setting of "
                       "/proc/sys/kernel/yama/ptrace_scope, or try again as the root user. For more details, see /etc/sysctl.d/10-ptrace.conf: "
                       f"Operation not permitted\nstrace: attach: ptrace(PTRACE_ATTACH, {values['p']}): Operation not permitted\n"), 1
        if not self._program_file(operands[0], shell):
            return err(f"{said}strace: Can't stat '{operands[0]}': No such file or directory\n"), 1
        return err(f"{said}strace: ptrace(PTRACE_TRACEME, ...): Operation not permitted\nstrace: PTRACE_SETOPTIONS: Operation not permitted\n"
                   f"strace: detach: waitpid({number}): No child processes\n" + ("" if "o" in values else f"strace: Process {number} detached\n")), 1

    def _cmd_ltrace(self, args, shell, username, is_root):
        _flags, values, operands = self._split_flags(args, "aAeFlnopsuwxD")
        why = ("Could not attach to process.  If your uid matches the uid of the target\nprocess, check the setting of "
               "/proc/sys/kernel/yama/ptrace_scope, or try\nagain as the root user.  For more details, see /etc/sysctl.d/10-ptrace.conf\n")
        if "p" in values:
            if not self._runs(values["p"], shell):
                return err(f"Cannot attach to pid {values['p']}: No such process\n"), 0
            return err(f"Cannot attach to pid {values['p']}: Operation not permitted\n{why}"), 0
        if not operands:
            return err("ltrace: too few arguments\nTry `ltrace --help' for more information.\n"), 1
        path = self._program_file(operands[0], shell)
        if not path:
            return "", 1
        return err(f"PTRACE_TRACEME: Operation not permitted\n{why}failed to initialize process {shell.fork()}: No such file or directory\n"
                   f"couldn't open program '{path}': No such file or directory\n"), 1

    def _runs(self, number: str, shell) -> bool:
        return number.isdigit() and self.fs.exists(f"/proc/{int(number[:9])}")

    def _program_file(self, name: str, shell) -> str:
        if "/" in name:
            return name if self.fs.is_file(self._path(name)) else ""
        return procfs.on_path(shell, self.fs, name)

    def _cmd_git(self, args, shell, username, is_root):
        verb = next((a for a in args if not a.startswith("-")), "")
        if not verb:
            return recorded("git", "--help") or ("", 1)
        if verb == "version":
            return "git version 2.25.1\n", 0
        if verb == "init":
            where = next((a for a in args[1:] if not a.startswith("-")), shell.cwd)
            path = self._path(where)
            self._cmd_mkdir(["-p", posixpath.join(path, ".git")], shell, username, is_root)
            return f"Initialized empty Git repository in {path}/.git/\n", 0
        if verb == "config":
            return "", 0 if len(args) > 2 else 1
        if self.fs.is_dir(posixpath.join(shell.cwd, ".git")):
            return ("On branch master\n\nNo commits yet\n\nnothing to commit (create/copy files and use \"git add\" to track)\n"
                    if verb == "status" else ""), 0
        return err("fatal: not a git repository (or any of the parent directories): .git\n"), 128

    def _cmd_install(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "mogtS")
        if "d" in flags:
            return self._cmd_mkdir(["-p", *operands], shell, username, is_root)
        if "t" in values:
            operands.append(values["t"])
        if len(operands) < 2:
            missing = "file operand" if not operands else f"destination file operand after '{operands[0]}'"
            return err(f"install: missing {missing}\nTry 'install --help' for more information.\n"), 1
        text, status = self._cmd_cp(operands, shell, username, is_root)
        if status:
            return text.replace("cp: ", "install: "), status
        target = self._path(operands[-1])
        if self.fs.is_dir(target):
            target = posixpath.join(target, posixpath.basename(operands[0]))
        self._cmd_chmod([values.get("m", "755"), target], shell, username, is_root)
        return "", 0

    def _cmd_mysqldump(self, args, shell, username, is_root):
        if not args:
            return ("Usage: mysqldump [OPTIONS] database [tables]\nOR     mysqldump [OPTIONS] --databases [OPTIONS] DB1 [DB2 DB3...]\n"
                    "OR     mysqldump [OPTIONS] --all-databases [OPTIONS]\nFor more options, use mysqldump --help\n"), 1
        me = "root" if is_root else (username or "user")
        named = next((a[2:] for a in args if a.startswith("-u") and len(a) > 2), me)
        return err(f"mysqldump: Got error: 1045: Access denied for user '{named}'@'localhost' (using password: "
                   f"{'YES' if any(a.startswith('-p') and len(a) > 2 for a in args) else 'NO'}) when trying to connect\n"), 2

    def _silent(self, args, shell, username, is_root):
        """An administrative program that says nothing when it works."""
        return ("", 0) if is_root else (err("Permission denied\n"), 1)

    _cmd_ldconfig = _cmd_logrotate = _cmd_visudo = _cmd_netplan = _cmd_dhclient = _silent
