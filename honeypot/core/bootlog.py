"""What the kernel said when this host started: ``dmesg`` and ``/var/log/dmesg``.

The lines are those of Ubuntu's 5.4 kernel on a small virtual machine,
written from memory and filled in from the same facts as ``lscpu``, ``free``
and ``ip``, so that none of them says a different machine.
"""

from __future__ import annotations

import random

from honeypot.core import hostfacts
from honeypot.core.identity import HostIdentity

_ERR, _WARN, _NOTE, _INFO = "err", "warn", "notice", "info"

#: Minutes of processor time a program takes in a day, where it is more than a few seconds.
_BUSY = {"systemd": 0.045, "rcu_sched": 0.21, "ksoftirqd/0": 0.03, "systemd-journal": 0.06, "mysqld": 3.4, "nginx": 0.02, "apache2": 0.055,
         "rsyslogd": 0.04, "dbus-daemon": 0.03, "php-fpm7.4": 0.02, "systemd-logind": 0.015, "jbd2/vda1-8": 0.05, "systemd-resolve": 0.012,
         "systemd-network": 0.01, "sshd": 0.006, "cron": 0.012, "kworker/0:0H-kblockd": 0.003, "migration/0": 0.004, "kcompactd0": 0.03}


def cpu_seconds(name: str, pid: int, age: float, kernel: bool = False) -> int:
    """The processor time a program has used since it started."""
    share = _BUSY.get(name, 0.0002 if kernel else 0.003) * (0.8 + pid * 37 % 40 / 100)
    return int(max(0.0, age) / 86400 * share * 60)


def lines(identity: HostIdentity) -> list[tuple[float, str, str]]:
    """Seconds since the start, level and text of every line."""
    rng = random.Random(f"{identity.seed}:bootlog")
    product, vendor, hypervisor = hostfacts.platform_facts(identity)
    cpu, cores, kb = hostfacts.cpu_facts(identity), identity.cpu_cores, identity.mem_kb
    top = kb * 1024 + 0x100000
    low = min(top, 0xBFFDA000)
    high = 0x100000000 + max(0, top - low)
    release, command = identity.kernel, f"BOOT_IMAGE=/boot/vmlinuz-{identity.kernel} root=UUID={hostfacts.root_uuid(identity)} ro console=tty1 console=ttyS0"
    disk = "vda"
    at, out = 0.0, []

    def say(text: str, step: float = 0.0, level: str = _INFO) -> None:
        nonlocal at
        at += step * rng.uniform(0.6, 1.4)
        out.append((at, level, text))

    def several(block: str, step: float = 0.0, level: str = _INFO) -> None:
        for text in block.strip("\n").split("\n"):
            say(text, step, level)

    say(f"Linux version {release} (buildd@lcy02-amd64-045) (gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.1)) {identity.kernel_build} "
        f"(Ubuntu {release.replace('-generic', '')}.{release.split('-')[1]}-generic 5.4.257)", level=_NOTE)
    several(f"""
Command line: {command}
KERNEL supported cpus:
  Intel GenuineIntel
  AMD AuthenticAMD
  Hygon HygonGenuine
  Centaur CentaurHauls
  zhaoxin   Shanghai  
x86/fpu: Supporting XSAVE feature 0x001: 'x87 floating point registers'
x86/fpu: Supporting XSAVE feature 0x002: 'SSE registers'
x86/fpu: Supporting XSAVE feature 0x004: 'AVX registers'
x86/fpu: xstate_offset[2]:  576, xstate_sizes[2]:  256
x86/fpu: Enabled xstate features 0x7, context size is 832 bytes, using 'standard' format.
BIOS-provided physical RAM map:
BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable
BIOS-e820: [mem 0x000000000009fc00-0x000000000009ffff] reserved
BIOS-e820: [mem 0x00000000000f0000-0x00000000000fffff] reserved
BIOS-e820: [mem 0x0000000000100000-0x{low - 1:016x}] usable
BIOS-e820: [mem 0x{low:016x}-0x{low + 0x25FFF:016x}] reserved
BIOS-e820: [mem 0x00000000fffc0000-0x00000000ffffffff] reserved""")
    if top > low:
        say(f"BIOS-e820: [mem 0x0000000100000000-0x{high - 1:016x}] usable")
    several(f"""
NX (Execute Disable) protection: active
SMBIOS 2.8 present.
DMI: {vendor} {product}, BIOS 1.13.0-1ubuntu1.1 04/01/2014
Hypervisor detected: {hypervisor}""")
    several(f"""
kvm-clock: Using msrs 4b564d01 and 4b564d00
kvm-clock: cpu 0, msr {rng.randrange(0x10000, 0x90000):x}001, primary cpu clock
kvm-clock: using sched offset of {rng.randrange(10 ** 9, 9 * 10 ** 12)} cycles
clocksource: kvm-clock: mask: 0xffffffffffffffff max_cycles: 0x1cd42e4dffb, max_idle_ns: 881590591483 ns""")
    several(f"""
tsc: Detected {identity.cpu_mhz:.3f} MHz processor
last_pfn = 0x{high >> 12:x} max_arch_pfn = 0x400000000
x86/PAT: Configuration [0-7]: WB  WC  UC- UC  WB  WP  UC- WT  
found SMP MP-table at [mem 0x000f5a90-0x000f5a9f]
check: Scanning 1 areas for low memory corruption
Using GB pages for direct mapping
RAMDISK: [mem 0x2e6f1000-0x3358bfff]
ACPI: Early table checksum verification disabled
ACPI: RSDP 0x00000000000F58A0 000014 (v00 BOCHS )
ACPI: RSDT 0x{low + 0x1A4F:016X} 000030 (v01 BOCHS  BXPCRSDT 00000001 BXPC 00000001)
ACPI: FACP 0x{low + 0x18CB:016X} 000074 (v01 BOCHS  BXPCFACP 00000001 BXPC 00000001)
ACPI: APIC 0x{low + 0x193F:016X} {0x78 + 8 * (cores - 1):06X} (v01 BOCHS  BXPCAPIC 00000001 BXPC 00000001)
ACPI: Local APIC address 0xfee00000
No NUMA configuration found
Faking a node at [mem 0x0000000000000000-0x{high - 1:016x}]
Zone ranges:
  DMA      [mem 0x0000000000001000-0x0000000000ffffff]
  DMA32    [mem 0x0000000001000000-0x00000000ffffffff]
  Normal   [mem 0x0000000100000000-0x{high - 1:016x}]
Movable zone start for each node
Early memory node ranges
  node   0: [mem 0x0000000000001000-0x000000000009efff]
  node   0: [mem 0x0000000000100000-0x{low - 1:016x}]
ACPI: PM-Timer IO Port: 0x608
IOAPIC[0]: apic_id 0, version 17, address 0xfec00000, GSI 0-23
Using ACPI (MADT) for SMP configuration information
smpboot: Allowing {cores} CPUs, 0 hotplug CPUs
[mem 0xc0000000-0xfffbffff] available for PCI devices
Booting paravirtualized kernel on {hypervisor}
setup_percpu: NR_CPUS:8192 nr_cpumask_bits:{cores} nr_cpu_ids:{cores} nr_node_ids:1
percpu: Embedded 60 pages/cpu s208896 r8192 d28672 u{max(262144, 2097152 // max(1, cores) // 262144 * 262144)}
Built 1 zonelists, mobility grouping on.  Total pages: {kb // 4 * 63 // 64}
Policy zone: Normal
Kernel command line: {command}
Dentry cache hash table entries: 2097152 (order: 12, 16777216 bytes, linear)
Inode-cache hash table entries: 1048576 (order: 11, 8388608 bytes, linear)
mem auto-init: stack:off, heap alloc:on, heap free:off
Memory: {kb - 90000}K/{kb + 60000}K available (14339K kernel code, 2400K rwdata, 5008K rodata, 2736K init, 4964K bss, 150000K reserved, 0K cma-reserved)
SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs={cores}, Nodes=1
ftrace: allocating 44508 entries in 174 pages
rcu: Hierarchical RCU implementation.
rcu: \tRCU restricting CPUs from NR_CPUS=8192 to nr_cpu_ids={cores}.
\tTasks RCU enabled.
rcu: RCU calculated value of scheduler-enlistment delay is 25 jiffies.
NR_IRQS: 524544, nr_irqs: {440 + 16 * cores}, preallocated irqs: 16
random: crng done (trusting CPU's manufacturer)
Console: colour VGA+ 80x25
printk: console [tty1] enabled
printk: console [ttyS0] enabled
ACPI: Core revision 20190816""")
    at = 0.004
    several(f"""
APIC: Switch to symmetric I/O mode setup
x2apic enabled
Calibrating delay loop (skipped) preset value.. {identity.cpu_mhz * 2:.2f} BogoMIPS (lpj={int(identity.cpu_mhz * 4000)})
pid_max: default: 32768 minimum: 301
LSM: Security Framework initializing
Yama: becoming mindful.
AppArmor: AppArmor initialized
Mount-cache hash table entries: 32768 (order: 6, 262144 bytes, linear)
Spectre V1 : Mitigation: usercopy/swapgs barriers and __user pointer sanitization
Spectre V2 : Mitigation: Retpolines
Spectre V2 : Spectre v2 / SpectreRSB mitigation: Filling RSB on context switch
Speculative Store Bypass: Vulnerable
Freeing SMP alternatives memory: 40K""", 0.004)
    say(f"smpboot: CPU0: {identity.cpu_model} (family: 0x{int(cpu.family):x}, model: 0x{int(cpu.model):x}, stepping: 0x{int(cpu.stepping):x})", 0.1)
    several("""
Performance Events: unsupported p6 CPU model, software events only.
rcu: Hierarchical SRCU implementation.
smp: Bringing up secondary CPUs ...""", 0.004)
    if cores > 1:
        say("x86: Booting SMP configuration:", 0.001)
        say(".... node  #0, CPUs:      " + " ".join(f" #{n}" for n in range(1, cores)), 0.001)
    several(f"""
smp: Brought up 1 node, {cores} CPU{'s' if cores > 1 else ''}
smpboot: Max logical packages: 1
smpboot: Total of {cores} processors activated ({identity.cpu_mhz * 2 * cores:.2f} BogoMIPS)
devtmpfs: initialized
x86/mm: Memory block size: 128MB
futex hash table entries: {256 * cores} (order: 4, 65536 bytes, linear)
NET: Registered protocol family 16
audit: initializing netlink subsys (disabled)
audit: type=2000 audit({int(identity.boot_time)}.{rng.randrange(100, 999)}:1): state=initialized audit_enabled=0 res=1
cpuidle: using governor menu
PCI: Using configuration type 1 for base access
HugeTLB registered 1.00 GiB page size, pre-allocated 0 pages
HugeTLB registered 2.00 MiB page size, pre-allocated 0 pages
ACPI: Added _OSI(Module Device)
ACPI: Added _OSI(Linux-Dell-Video)
ACPI: 1 ACPI AML tables successfully acquired and loaded
ACPI: Interpreter enabled
ACPI: (supports S0 S3 S4 S5)
ACPI: PCI Root Bridge [PCI0] (domain 0000 [bus 00-ff])
PCI host bridge to bus 0000:00
pci 0000:00:00.0: [8086:1237] type 00 class 0x060000
pci 0000:00:01.0: [8086:7000] type 00 class 0x060100""", 0.006)
    several("""
pci 0000:00:02.0: [1013:00b8] type 00 class 0x030000
pci 0000:00:03.0: [1af4:1000] type 00 class 0x020000
pci 0000:00:04.0: [1af4:1001] type 00 class 0x010000""", 0.004)
    several("""
SCSI subsystem initialized
libata version 3.00 loaded.
vgaarb: loaded
clocksource: Switched to clocksource kvm-clock
VFS: Disk quotas dquot_6.6.0
AppArmor: AppArmor Filesystem Enabled
pnp: PnP ACPI: found 5 devices
NET: Registered protocol family 2
TCP established hash table entries: 65536 (order: 7, 524288 bytes, linear)
TCP: Hash tables configured (established 65536 bind 65536)
NET: Registered protocol family 1
Trying to unpack rootfs image as initramfs...""", 0.012)
    say("Freeing initrd memory: 80492K", 0.45)
    several("""
check: Scanning for low memory corruption every 60 seconds
Initialise system trusted keyrings
Key type blacklist registered
workingset: timestamp_bits=36 max_order=22 bucket_order=0
zbud: loaded
squashfs: version 4.0 (2009/01/31) Phillip Lougher
fuse: init (API version 7.31)
Key type asymmetric registered
Asymmetric key parser 'x509' registered
Block layer SCSI generic (bsg) driver version 0.4 loaded (major 243)
io scheduler mq-deadline registered
Serial: 8250/16550 driver, 32 ports, IRQ sharing enabled
00:04: ttyS0 at I/O 0x3f8 (irq = 4, base_baud = 115200) is a 16550A
loop: module loaded""", 0.01)
    size = identity.disk_total_kb * 2
    say(f"virtio_blk virtio1: [{disk}] {size} 512-byte logical blocks ({size * 512 / 1e9:.1f} GB/{size / 2 ** 21:.1f} GiB)", 0.02)
    several(f"""
 {disk}: {disk}1
libphy: Fixed MDIO Bus: probed
tun: Universal TUN/TAP device driver, 1.6
PPP generic driver version 2.4.2
i8042: PNP: PS/2 Controller [PNP0303:KBD,PNP0f13:MOU] at 0x60,0x64 irq 1,12
mousedev: PS/2 mouse device common for all mice
rtc_cmos 00:00: registered as rtc0
device-mapper: uevent: version 1.0.3
drop_monitor: Initializing network drop monitor service
NET: Registered protocol family 10
Segment Routing with IPv6
NET: Registered protocol family 17
Key type dns_resolver registered
sched_clock: Marking stable ({int(at * 1e9)}, {rng.randrange(10 ** 7, 9 * 10 ** 7)})->({int(at * 1e9) + 10 ** 7}, {rng.randrange(-9 * 10 ** 6, -10 ** 6)})
Loading compiled-in X.509 certificates
Loaded X.509 cert 'Build time autogenerated kernel key: {rng.getrandbits(160):040x}'
zswap: loaded using pool lzo/zbud
Key type encrypted registered
AppArmor: AppArmor sha1 policy hashing enabled
Freeing unused decrypted memory: 2040K
Freeing unused kernel image memory: 2736K
Write protecting the kernel read-only data: 22528k
x86/mm: Checked W+X mappings: passed, no W+X pages found.
Run /init as init process""", 0.008)
    say(f"EXT4-fs ({disk}1): mounted filesystem with ordered data mode. Opts: (null)", 0.35)
    say("systemd[1]: Inserted module 'autofs4'", 0.5)
    several(f"""
systemd[1]: systemd 245.4-4ubuntu3.24 running in system mode. (+PAM +AUDIT +SELINUX +IMA +APPARMOR +SMACK +SYSVINIT +UTMP +LIBCRYPTSETUP +GCRYPT +GNUTLS +ACL +XZ +LZ4 +SECCOMP +BLKID +ELFUTILS +KMOD +IDN2 -IDN +PCRE2 default-hierarchy=hybrid)
systemd[1]: Detected virtualization {hypervisor.lower()}.
systemd[1]: Detected architecture x86-64.
systemd[1]: Set hostname to <{identity.hostname}>.
systemd[1]: Created slice system-modprobe.slice.
systemd[1]: Created slice system-serial\\x2dgetty.slice.
systemd[1]: Created slice User and Session Slice.
systemd[1]: Reached target Local Encrypted Volumes.
systemd[1]: Listening on Syslog Socket.
systemd[1]: Listening on Journal Socket.
systemd[1]: Listening on udev Kernel Socket.
systemd[1]: Mounting Huge Pages File System...
systemd[1]: Starting Load Kernel Modules...
systemd[1]: Starting Remount Root and Kernel File Systems...
EXT4-fs ({disk}1): re-mounted. Opts: errors=remount-ro
systemd[1]: Started Journal Service.""", 0.02)
    say(f"systemd-journald[{rng.randint(290, 420)}]: Received client request to flush runtime journal.", 0.06)
    if identity.swap_kb:
        say(f"Adding {identity.swap_kb}k swap on /swap.img.  Priority:-2 extents:6 across:{identity.swap_kb + 8192}k FS", 0.2)
    several("""
input: PC Speaker as /devices/platform/pcspkr/input/input5
cryptd: max_cpu_qlen set to 1000
AVX2 version of gcm_enc/dec engaged.
AES CTR mode by8 optimization enabled""", 0.05)
    for number, profile in enumerate(("lsb_release", "nvidia_modprobe", "/usr/bin/man", "man_filter", "man_groff", "/usr/sbin/tcpdump"), 2):
        say(f"audit: type=1400 audit({identity.boot_time + at:.3f}:{number}): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" "
            f"name=\"{profile}\" pid={430 + number} comm=\"apparmor_parser\"", 0.03, _NOTE)
    say("IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready", 0.4)
    at = max(at, (identity.last_login_time - identity.boot_time) * rng.uniform(0.3, 0.95))
    say("TCP: request_sock_TCP: Possible SYN flooding on port 80. Sending cookies.  Check SNMP counters.")
    return out


def dmesg(identity: HostIdentity, flags: str = "", levels: frozenset[str] = frozenset(), since: float = -1.0) -> str:
    """The ring buffer: ``-T`` with dates, ``-t`` without times, ``-x`` with levels."""
    out = []
    for at, level, text in lines(identity):
        if at <= since or levels and level not in levels:
            continue
        stamp = f"[{at:12.6f}] "
        if "T" in flags:
            stamp = f"[{hostfacts.local_time(identity, identity.boot_time + at):%a %b %e %H:%M:%S %Y}] "
        elif "t" in flags:
            stamp = ""
        facility = "daemon" if text.startswith("systemd") else "kern"
        lead = f"{facility:<6}:{level:<6}: " if "x" in flags else ""
        out.append(f"{lead}{stamp}{text}\n")
    return "".join(out)
