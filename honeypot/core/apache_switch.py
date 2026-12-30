"""``a2enmod``, ``a2dismod``, ``a2ensite``, ``a2dissite``, ``a2enconf``, ``a2disconf``.

Messages, links and dependencies as in the Perl script Ubuntu ships. The
modules, sites and dependencies themselves are the recorded files of the
package under ``/etc/apache2``.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import TYPE_CHECKING

from honeypot.core.shell_state import DroppedFile
from honeypot.core.streams import err

if TYPE_CHECKING:
    from honeypot.core.vfs import FsView

PROGRAMS = tuple(f"a2{way}{what}" for way in ("en", "dis") for what in ("mod", "site", "conf"))
_TOP = "/etc/apache2"
#: Of the modules a2dismod wants a sentence typed for, or ``-f``.
_ESSENTIAL = frozenset("alias auth_basic authn_file authz_host authz_user autoindex deflate dir env filter logio mime negotiation "
                       "setenvif unixd version watchdog".split())


class Switch:
    def __init__(self, fs: "FsView", program: str, may_write: bool) -> None:
        self.fs, self.may_write = fs, may_write
        self.enable = program.startswith("a2en")
        self.what = {"mod": "module"}.get(program[4 if self.enable else 5:], program[4 if self.enable else 5:])
        self.dir = {"module": "mods", "site": "sites", "conf": "conf"}[self.what]
        self.suffix = ".load" if self.what == "module" else ".conf"
        self.changed = self.force = False
        self.out: list[str] = []

    def _at(self, name: str, state: str) -> str:
        return f"{_TOP}/{self.dir}-{state}/{name}"

    def run(self, arguments: list[str]) -> tuple[str, int]:
        names = [a for a in arguments if not a.startswith("-")]
        quiet = "-q" in arguments or "--quiet" in arguments
        self.force = "-f" in arguments or "--force" in arguments
        there = [name.removesuffix(self.suffix) for name, _entry in self.fs.listdir(self._at("", "available" if self.enable else "enabled").rstrip("/"))
                 if name.endswith(self.suffix)]
        if not names:
            return f"Your choices are: {' '.join(there)}\nWhich {self.what}(s) do you want to {'enable' if self.enable else 'disable'} (wildcards ok)?\n", 0
        status, chosen = 0, []
        for name in names[:32]:
            name = name.removesuffix(self.suffix)
            matching = [n for n in there if fnmatch.fnmatchcase(n, name)] if re.search(r"[*?\[]", name) else [name]
            if not matching:
                self.out.append(err(f"ERROR: No {self.what} found matching {name}!\n"))
                status = 1
            chosen += matching
        for name in chosen:
            if not self._switch(name):
                status = 1
        if self.changed and not quiet:
            self.out.append("To activate the new configuration, you need to run:\n"
                            f"  systemctl {'restart' if self.what == 'module' else 'reload'} apache2\n")
        return "".join(self.out), status

    def _needs(self, name: str) -> list[str]:
        text = (self.fs.read(f"{_TOP}/mods-available/{name}.load") or b"").decode("utf-8", "replace")
        found = re.match(r"(?:\s*(?:#.*)?\n)*?# Depends:[ \t]+(.*)", text)
        return found.group(1).split() if found else []

    def _switch(self, name: str, depth: int = 0) -> bool:
        title = self.what.capitalize()
        available, enabled = self._at(name + self.suffix, "available"), self._at(name + self.suffix, "enabled")
        if not self.fs.exists(available) or "/" in name or depth > 8:
            self.out.append(err(f"ERROR: {title} {name} does not exist!\n"))
            return False
        links = [enabled]
        if self.what == "module":
            if self.fs.exists(f"{_TOP}/mods-available/{name}.conf"):
                links.append(f"{_TOP}/mods-enabled/{name}.conf")
            if self.enable:
                for needed in self._needs(name):
                    self.out.append(f"Considering dependency {needed} for {name}:\n")
                    if not self._switch(needed, depth + 1):
                        self.out.append(err(f"ERROR: Could not enable dependency {needed} for {name}, aborting\n"))
                        return False
            else:
                users = [n.removesuffix(".load") for n, _entry in self.fs.listdir(f"{_TOP}/mods-enabled")
                         if n.endswith(".load") and name in self._needs(n.removesuffix(".load"))]
                if users:
                    self.out.append(err(f"ERROR: The following modules depend on {name} and need to be disabled first: {' '.join(users)}\n"))
                    return False
        present = [link for link in links if self.fs.lookup(link, follow=False) is not None]
        if bool(present) == self.enable:
            self.out.append(f"{title} {name} already {'enabled' if self.enable else 'disabled'}\n")
            return True
        if not self.enable and self.what == "module" and name in _ESSENTIAL and not self.force:
            self.out.append("WARNING: The following essential module will be disabled.\nThis might result in unexpected behavior and should NOT be done\n"
                            f"unless you know exactly what you are doing!\n {name}\n\n"
                            "To continue type in the phrase 'Yes, do as I say!' or retry by passing '-f': Aborting\n")
            return False
        if self.enable:
            self.out.append(f"Enabling {self.what} {name}.\n")
            if name == "ssl":
                self.out.append("See /usr/share/doc/apache2/README.Debian.gz on how to configure SSL and create self-signed certificates.\n")
        for link in links if self.enable else present:
            if not self.may_write:
                self.out.append(err(f"Could not {'create' if self.enable else 'remove'} {link}: Permission denied\n"))
                return False
            if self.enable:
                target = f"../{self.dir}-available/{posixpath.basename(link)}"
                self.fs.shell.add_file(link, DroppedFile(name=posixpath.basename(link), size=len(target), link=target))
            else:
                self.fs.shell.remove_path(link, False)
        if not self.enable:
            self.out.append(f"{title} {name} disabled.\n")
        self.changed = True
        return True


def modules(fs: "FsView") -> list[str]:
    """The modules the configuration loads, in the order Apache lists them."""
    return sorted(name.removesuffix(".load") for name, _entry in fs.listdir(f"{_TOP}/mods-enabled") if name.endswith(".load"))
