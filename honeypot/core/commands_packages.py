"""``dpkg`` and ``apt``: what is installed, and why nothing new can be.

The list of packages is the real one of a stock Ubuntu 20.04 server, with the
services this host claims to run added to it. Installing always meets the
lock that ``unattended-upgrades`` holds, which is the everyday reason for it
to fail and commits the decoy to nothing.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from functools import lru_cache
from typing import NamedTuple, Optional

from honeypot.core import package_files
from honeypot.core.program_texts import dpkg_status, package_names, packages_with, recorded
from honeypot.core.streams import err

_COLUMNS = ("Name", "Version", "Architecture", "Description")
_SPARE = {"required", "important"}


class Installed(NamedTuple):
    name: str
    version: str
    architecture: str
    summary: str
    #: The whole entry in ``/var/lib/dpkg/status``.
    stanza: str

    @property
    def shown(self) -> str:
        """The name as dpkg writes it: with the architecture if it may be both."""
        return f"{self.name}:{self.architecture}" if "\nMulti-Arch: same" in self.stanza else self.name

    def field(self, name: str) -> str:
        found = re.search(rf"^{re.escape(name)}: ?(.*(?:\n .*)*)", self.stanza, re.M)
        return found.group(1) if found else ""


@lru_cache(maxsize=4)
def installed(services: frozenset[str]) -> dict[str, Installed]:
    """Every package of a stock server and of the sets in ``services``."""
    found: dict[str, Installed] = {}
    for stanza in [s for s in dpkg_status().split("\n\n") if s.strip()] + list(package_files.stanzas(services)):
        fields = dict(re.findall(r"^(Package|Version|Architecture|Description): (.*)$", stanza, re.M))
        if "Package" in fields:
            found.setdefault(fields["Package"], Installed(
                fields["Package"], fields.get("Version", ""), fields.get("Architecture", "all"),
                fields.get("Description", ""), stanza.strip("\n")))
    return dict(sorted(found.items()))


def status_file(identity) -> bytes:
    """``/var/lib/dpkg/status`` for this host."""
    return ("\n\n".join(p.stanza for p in installed(package_files.sets_of(identity)).values()) + "\n\n").encode()


class PackageCommands:
    """Mixed into the command table: package management."""

    def _packages(self) -> dict[str, Installed]:
        return installed(package_files.sets_of(self.identity))

    def _has_package(self, name: str) -> bool:
        name = name.split("=", 1)[0].split(":", 1)[0]
        return name in self._packages()

    def _is_package(self, name: str) -> bool:
        """Whether Ubuntu has such a package, going by the commands it knows."""
        return self._has_package(name) or bool(packages_with(name)) or name in package_names()

    def _lock_holder(self) -> int:
        return next((p.pid for p in self._processes() if p.name == "unattended-upgr"), 1204)

    # -- dpkg --------------------------------------------------------------

    def _cmd_dpkg(self, args, shell, username, is_root):
        if not args:
            return recorded("dpkg") or ("", 2)
        flags = [a for a in args if a.startswith("-")]
        operands = [a for a in args if not a.startswith("-")]
        packages = self._packages()
        action = flags[0] if flags else ""
        if action in ("-l", "--list"):
            return self._dpkg_list(operands)
        if action in ("-s", "--status", "-L", "--listfiles"):
            return self._dpkg_describe(operands, action in ("-s", "--status"))
        if action in ("-S", "--search"):
            return self._dpkg_search(operands)
        if action == "--get-selections":
            chosen = [p for p in packages.values() if not operands or any(fnmatch.fnmatch(p.name, o) for o in operands)]
            return "".join(f"{p.shown}{chr(9) * max(1, 6 - len(p.shown) // 8)}install\n" for p in chosen), 0
        if action in ("--print-architecture", "--print-foreign-architectures"):
            return ("amd64\n" if action == "--print-architecture" else "i386\n"), 0
        if action in ("-C", "--audit", "--configure", "--verify", "-V") and (is_root or action != "--configure"):
            return "", 0
        if action in ("-i", "--install", "--unpack", "-r", "--remove", "-P", "--purge", "--configure"):
            if not is_root:
                return err("dpkg: error: requested operation requires superuser privilege\n"), 2
            if not operands:
                return err(f"dpkg: error: {action} needs at least one package {'archive file ' if 'i' in action else 'name '}argument\n\n"
                           "Type dpkg --help for help about installing and deinstalling packages [*];\n"
                           "Use 'apt' or 'aptitude' for user-friendly package management;\n"
                           "Type dpkg -Dhelp for a list of dpkg debug flag values;\n"
                           "Type dpkg --force-help for a list of forcing options;\n"
                           "Type dpkg-deb --help for help about manipulating *.deb files;\n\n"
                           "Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !\n"), 2
            if action in ("-i", "--install", "--unpack"):
                missing = [o for o in operands if self.fs.lookup(self._path(o)) is None]
                if missing:
                    return err("".join(f"dpkg: error: cannot access archive '{o}': No such file or directory\n" for o in missing)), 2
            elif all(o not in packages for o in operands):
                return err("".join(f"dpkg: warning: ignoring request to remove {o} which isn't installed\n" for o in operands)), 0
            return err("dpkg: error: dpkg frontend is locked by another process\n"), 2
        known = recorded("dpkg", action)
        if known is not None:
            return known
        return err(f"dpkg: error: unknown option {action}\n\nType dpkg --help for help about installing and deinstalling packages [*];\n"
                   if action else "dpkg: error: need an action option\n\nType dpkg --help for help about installing and deinstalling packages [*];\n"), 2

    def _cmd_dpkg_query(self, args, shell, username, is_root):
        layout = "${binary:Package}\\t${Version}\\n"
        operands, action = [], ""
        rest = iter(args)
        for arg in rest:
            if arg.startswith(("--showformat=", "-f=")):
                layout = arg.split("=", 1)[1]
            elif arg in ("-f", "--showformat"):
                layout = next(rest, layout)
            elif arg.startswith("-f"):
                layout = arg[2:]
            elif arg.startswith("-"):
                action = arg
            else:
                operands.append(arg)
        if action not in ("-W", "--show"):
            return self._cmd_dpkg([action, *operands] if action else [], shell, username, is_root)
        out, missing = [], []
        for pattern in operands or ["*"]:
            found = [p for p in self._packages().values() if fnmatch.fnmatchcase(p.name, pattern)]
            if not found:
                missing.append(err(f"dpkg-query: no packages found matching {pattern}\n"))
            out += [self._filled(layout, package) for package in found]
        return "".join(missing + out), 1 if missing else 0

    @staticmethod
    def _filled(layout: str, package: Installed) -> str:
        special = {"binary:Package": package.shown, "db:Status-Abbrev": "ii ", "binary:Summary": package.summary,
                   "db:Status-Status": "installed", "source:Package": package.field("Source").split(" ")[0] or package.name}

        def value(match: re.Match) -> str:
            name, _semi, width = match.group(1).partition(";")
            text = special.get(name, package.field(name))
            if not re.fullmatch(r"-?\d{1,3}", width):
                return text
            return text.ljust(int(width[1:])) if width[0] == "-" else text.rjust(int(width))

        text = layout[:512].replace("\\n", "\n").replace("\\t", "\t")
        return re.sub(r"\$\{([^}]{1,64})\}", value, text)

    def _dpkg_list(self, patterns: list[str]) -> tuple[str, int]:
        packages = self._packages().values()
        out, chosen = [], []
        for pattern in patterns or ["*"]:
            found = [p for p in packages if fnmatch.fnmatchcase(p.name, pattern) or p.shown == pattern]
            if not found:
                out.append(err(f"dpkg-query: no packages found matching {pattern}\n"))
            chosen += found
        if not chosen:
            return "".join(out), 1
        rows = [(p.shown, p.version, p.architecture, p.summary) for p in sorted(set(chosen))]
        name, version, arch = (max(least, *(len(r[i]) for r in rows)) for i, least in ((0, 14), (1, 14), (2, 12)))
        summary = max(33, *(len(r[3]) for r in rows))
        if self.terminal:
            summary = max(14, min(summary, 80 - (name + version + arch + 8)))

        def line(state: str, cells) -> str:
            text = f"{state} {cells[0]:<{name}} {cells[1]:<{version}} {cells[2]:<{arch}} {cells[3][:summary]}"
            return text.rstrip() + "\n"

        ruler = "+++-" + "-".join("=" * width for width in (name, version, arch, summary)) + "\n"
        head = ("Desired=Unknown/Install/Remove/Purge/Hold\n"
                "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
                "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n")
        body = "".join(line("ii ", row) for row in rows)
        return "".join(out) + head + line("||/", _COLUMNS) + ruler + body, 1 if out else 0

    def _dpkg_describe(self, names: list[str], status: bool) -> tuple[str, int]:
        if not names:
            return err(f"dpkg-query: error: --{'status' if status else 'listfiles'} needs at least one package name argument\n\n"
                       "Use --help for help about querying packages.\n"), 2
        out, missing = [], False
        for name in names[:64]:
            package = self._packages().get(name.split(":", 1)[0])
            if package is None:
                missing = True
                out.append(err(f"dpkg-query: package '{name}' is not installed" + (" and no information is available\n" if status else "\n")))
            elif status:
                out.append(package.stanza + "\n" + ("\n" if len(names) > 1 else ""))
            else:
                out.append(("\n" if out else "") + self._files_of(package.name))
        if missing:
            out.append(err("Use dpkg --info (= dpkg-deb --info) to examine archive files.\n" if status
                           else "Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n"))
        return "".join(out), 1 if missing else 0

    def _files_of(self, name: str) -> str:
        lists = package_files.lists(package_files.sets_of(self.identity))
        return lists.get(name) or lists.get(f"{name}:amd64") or "/.\n"

    def _dpkg_search(self, patterns: list[str]) -> tuple[str, int]:
        if not patterns:
            return err("dpkg-query: error: --search needs at least one file name pattern argument\n\n"
                       "Use --help for help about querying packages.\n"), 2
        out, missing = [], False
        lists = package_files.lists(package_files.sets_of(self.identity))
        for pattern in patterns[:8]:
            if pattern[:1] not in ("*", "?", "[", "/"):
                pattern = f"*{pattern}*"
            globbed = any(c in pattern for c in "*?[\\")
            if not globbed:
                wanted = pattern.rstrip("/") or "/."
                found = {wanted: [name for name, files in lists.items() if f"\n{wanted}\n" in "\n" + files]}
            else:
                inner = pattern[1:-1]
                shape = (lambda path, part=inner: part in path) if pattern == f"*{inner}*" and not any(c in inner for c in "*?[\\") else re.compile(
                    fnmatch.translate(pattern)).match
                found = {}
                for name, files in lists.items():
                    for path in files.split("\n")[:-1]:
                        if shape(path):
                            found.setdefault(path, []).append(name)
            if not any(found.values()):
                missing = True
                out.append(err(f"dpkg-query: no path found matching pattern {pattern}\n"))
                continue
            out += [f"{', '.join(names)}: {path}\n" for path, names in found.items()]
        return "".join(out), 1 if missing else 0

    # -- apt ---------------------------------------------------------------

    def _cmd_apt(self, args, shell, username, is_root):
        text, status = self._apt("apt", args, is_root)
        if not self.terminal and args and not args[0].startswith("-"):
            text = err("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n") + text
        return text, status

    def _cmd_apt_get(self, args, shell, username, is_root):
        return self._apt("apt-get", args, is_root)

    def _cmd_apt_cache(self, args, shell, username, is_root):
        words = [a for a in args if not a.startswith("-")]
        if words[:1] == ["policy"] and words[1:]:
            return "".join(self._policy(name) for name in words[1:9]), 0
        if words[:1] in (["search"], ["show"], ["showpkg"], ["depends"]):
            return self._look_up("apt-cache", words)
        return recorded("apt-cache") if not words else (err(f"E: Invalid operation {words[0]}\n"), 100)

    def _look_up(self, tool: str, words: list[str]) -> tuple[str, int]:
        if words[0] == "search":
            wanted = [w.lower() for w in words[1:9]]
            if not wanted:
                return err("E: You must give at least one search pattern\n"), 100
            return "".join(f"{p.name} - {p.summary}\n" for p in self._packages().values()
                           if all(w in f"{p.name} {p.summary}".lower() for w in wanted)), 0
        out, missing = [], False
        for name in words[1:9]:
            package = self._packages().get(name)
            if package is not None:
                out.append(re.sub(r"\nStatus: .*|\nConffiles:(\n .*)*", "", package.stanza) + "\n\n")
            elif not self._is_package(name):
                missing = True
                out.append(err(f"N: Unable to locate package {name[:64]}\n"))
        if missing or not out:
            out.append(err("E: No packages found\n"))
        return "".join(out), 100 if missing or not out else 0

    def _policy(self, name: str) -> str:
        package = self._packages().get(name)
        offered = next((p.version for p in packages_with(name) if p.name == name), "")
        version = package.version if package else offered
        if not version:
            return ""
        suite, component = _suite(version).split(",")[0], "main"
        source = f"        500 http://archive.ubuntu.com/ubuntu {suite}/{component} amd64 Packages\n"
        if package is None:
            return f"{name}:\n  Installed: (none)\n  Candidate: {version}\n  Version table:\n     {version} 500\n{source}"
        return (f"{name}:\n  Installed: {version}\n  Candidate: {version}\n  Version table:\n *** {version} 500\n{source}"
                "        100 /var/lib/dpkg/status\n")

    def _apt(self, tool: str, args: list[str], is_root: bool) -> tuple[str, int]:
        words = [a for a in args if not a.startswith("-")]
        verb = words[0] if words else ""
        quiet = "-qq" in args
        done = " Done" if self.terminal else ""
        lists = "" if quiet else f"Reading package lists...{done}\n"
        preamble = "" if quiet else (f"{lists}Building dependency tree{'       ' if self.terminal else '...'}\n"
                                     f"Reading state information...{done}\n")
        nothing = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
        changes = ("install", "reinstall", "remove", "purge", "upgrade", "dist-upgrade", "full-upgrade", "autoremove", "build-dep")
        if not words:
            option = next((a for a in args if a in ("-v", "--version", "-h", "--help")), "")
            return recorded(tool, "--version" if option in ("-v", "--version") else "--help" if option else "") or ("", 1)
        if verb == "update" and not is_root:
            return lists + err("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n"
                               "E: Unable to lock directory /var/lib/apt/lists/\n"), 100
        if verb in changes and not is_root:
            return err("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                       "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n"), 100
        if verb == "update":
            suites = [("archive", "focal"), ("archive", "focal-updates"), ("archive", "focal-backports"), ("security", "focal-security")]
            hits = "" if quiet else "".join(f"Hit:{n} http://{h}.ubuntu.com/ubuntu {s} InRelease\n" for n, (h, s) in enumerate(suites, 1))
            return hits + (preamble + "All packages are up to date.\n" if tool == "apt" and not quiet else lists), 0
        if verb in ("install", "reinstall", "build-dep"):
            return self._apt_install(preamble, nothing, words[1:33])
        if verb in ("remove", "purge") and words[1:]:
            unknown = [p for p in words[1:33] if not self._is_package(p)]
            if unknown:
                return preamble + err("".join(f"E: Unable to locate package {p[:64]}\n" for p in unknown)), 100
            if any(self._has_package(p) for p in words[1:33]):
                return self._locked()
            absent = "".join(f"Package '{p}' is not installed, so not removed\n" for p in words[1:33])
            return preamble + absent + nothing, 0
        if verb in changes:
            return preamble + ("" if verb in ("remove", "purge", "autoremove") else "Calculating upgrade...\n" if not self.terminal
                               else "Calculating upgrade... Done\n") + nothing, 0
        if verb == "list" and tool == "apt":
            return self._apt_list(args, words[1:])
        if verb in ("search", "show") and tool == "apt":
            return self._look_up(tool, words)
        if verb in ("clean", "autoclean", "check", "source", "download", "changelog", "edit-sources", "moo"):
            return (preamble if verb in ("autoclean", "check") else ""), 0
        return err(f"E: Invalid operation {verb}\n"), 100

    def _locked(self) -> tuple[str, int]:
        """An upgrade in the background: the ordinary reason on Ubuntu."""
        return err("E: Could not get lock /var/lib/dpkg/lock-frontend. "
                   f"It is held by process {self._lock_holder()} (unattended-upgr)\n"
                   "N: Be aware that removing the lock file is not a solution and may break your system.\n"
                   "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), "
                   "is another process using it?\n"), 100

    def _apt_install(self, preamble: str, nothing: str, wanted: list[str]) -> tuple[str, int]:
        unknown = [p for p in wanted if not self._is_package(p)]
        if unknown:
            return preamble + err("".join(f"E: Unable to locate package {p[:64]}\n" for p in unknown)), 100
        if any(not self._has_package(p) for p in wanted):
            return self._locked()
        already = "".join(f"{p} is already the newest version ({self._version_of(p)}).\n" for p in wanted)
        return preamble + already + nothing, 0

    def _version_of(self, name: str) -> str:
        packages = self._packages()
        name = name.split("=", 1)[0].split(":", 1)[0]
        package: Optional[Installed] = packages.get(name) or next((p for n, p in packages.items() if n.startswith(name)), None)
        return package.version if package else "1.0-1"

    def _apt_list(self, args: list[str], patterns: list[str]) -> tuple[str, int]:
        head = f"Listing...{' Done' if self.terminal else ''}\n"
        if "--upgradable" in args or "--upgradeable" in args:
            return head, 0
        chosen = [p for p in self._packages().values() if not patterns or any(fnmatch.fnmatchcase(p.name, o) for o in patterns)]
        return head + "".join(
            f"{p.name}/{_suite(p.version)},now {p.version} {p.architecture} "
            f"[installed{'' if p.name in package_files.ASKED_FOR or p.field('Priority') in _SPARE or p.field('Essential') else ',automatic'}]\n" for p in chosen), 0


def _suite(version: str) -> str:
    """Where a version came from: a point release was a later update."""
    return "focal-updates,focal-security" if re.search(r"ubuntu\d+\.\d|~?20\.04|\+esm", version) else "focal"
