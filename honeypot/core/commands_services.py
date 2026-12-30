"""Commands that change the machine: services, its name, its firewall.

They change :class:`~honeypot.core.machine.Machine`, which every command that
describes the machine reads.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import NamedTuple, Optional

from honeypot.core import apache_switch, hostfacts
from honeypot.core.commands_inspect import moment_of
from honeypot.core.machine import MAX_RULES
from honeypot.core.shell_state import OWN_OUTPUT
from honeypot.core.program_texts import recorded
from honeypot.core.commands_files import to_text
from honeypot.core.streams import err

#: Units that are daemons in the process table: (unit, description, process).
_UNITS = {
    "ssh": ("ssh.service", "OpenBSD Secure Shell server", "sshd"),
    "sshd": ("ssh.service", "OpenBSD Secure Shell server", "sshd"),
    "cron": ("cron.service", "Regular background program processing daemon", "cron"),
    "rsyslog": ("rsyslog.service", "System Logging Service", "rsyslogd"),
    "syslog": ("rsyslog.service", "System Logging Service", "rsyslogd"),
    "mysql": ("mysql.service", "MySQL Community Server", "mysqld"),
    "nginx": ("nginx.service", "A high performance web server and a reverse proxy server", "nginx"),
    "apache2": ("apache2.service", "The Apache HTTP Server", "apache2"),
    "vsftpd": ("vsftpd.service", "vsftpd FTP server", "vsftpd"),
    "proftpd": ("proftpd.service", "LSB: Starts ProFTPD daemon", "proftpd"),
    "inetd": ("inetd.service", "Internet superserver", "inetd"),
    "php7.4-fpm": ("php7.4-fpm.service", "The PHP 7.4 FastCGI Process Manager", "php-fpm7.4"),
    "dbus": ("dbus.service", "D-Bus System Message Bus", "dbus-daemon"),
    "networkd-dispatcher": ("networkd-dispatcher.service", "Dispatcher daemon for systemd-networkd", "networkd-dispat"),
    "systemd-journald": ("systemd-journald.service", "Journal Service", "systemd-journal"),
    "systemd-logind": ("systemd-logind.service", "Login Service", "systemd-logind"),
    "systemd-networkd": ("systemd-networkd.service", "Network Service", "systemd-network"),
    "systemd-resolved": ("systemd-resolved.service", "Network Name Resolution", "systemd-resolve"),
    "systemd-timesyncd": ("systemd-timesyncd.service", "Network Time Synchronization", "systemd-timesyn"),
    "systemd-udevd": ("systemd-udevd.service", "udev Kernel Device Manager", "systemd-udevd"),
    "unattended-upgrades": ("unattended-upgrades.service", "Unattended Upgrades Shutdown", "unattended-upgr"),
}
#: These also have a script in ``/etc/init.d`` that systemctl keeps in step.
_WITH_SCRIPT = {"ssh", "cron", "rsyslog", "mysql", "nginx", "apache2", "vsftpd", "proftpd", "php7.4-fpm", "dbus", "ufw", "apparmor"}
#: Installed and enabled, with nothing left running: described when asked.
_DONE_AT_BOOT = {
    "apparmor": "Load AppArmor profiles", "ufw": "Uncomplicated firewall", "ondemand": "Set the CPU Frequency Scaling governor",
    "rsync": "fast remote file copy program daemon", "console-setup": "Set console font and keymap",
}
_ACTIONS = ("start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "force-reload", "kill", "enable", "disable",
            "reenable", "mask", "unmask")
_DENIED = "See system logs and 'systemctl status {0}' for details.\n"


#: What Ubuntu's Apache loads as installed, and the two this site needs.
_BUILT_IN = ("core", "so", "watchdog", "http", "log_config", "logio", "version", "unixd")


class Unit(NamedTuple):
    #: Its name without ``.service``.
    key: str
    description: str
    path: str
    #: The daemon's name in the process table; "" for the visitor's own.
    process: str
    #: What a unit file of the visitor's runs.
    command: str = ""


class ServiceCommands:
    # -- the process table as this visitor has left it ----------------------

    def _processes(self):
        return self.shell.machine.processes(self.identity)

    def _process_named(self, name: str):
        return self.shell.machine.named(self.identity, name)

    def _listeners(self):
        return self.shell.machine.listeners(self.identity)

    # -- systemctl ----------------------------------------------------------

    def _unit(self, name: str) -> Optional[Unit]:
        key = name[:-8] if name.endswith(".service") else name
        for folder in ("/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
            path = f"{folder}/{key}.service"
            if not re.fullmatch(r"[\w@.:-]{1,200}", key) or not self.shell.is_theirs(path):
                continue
            text = (self.fs.read(path, 65536) or b"").decode("utf-8", "replace")
            fields = dict(re.findall(r"^\s*(Description|ExecStart)\s*=\s*[-@+!]*(.*?)\s*$", text, re.M))
            return Unit(key, fields.get("Description", f"{key}.service"), path, "", fields.get("ExecStart", ""))
        known = _UNITS.get(key)
        if known is not None and any(p.name == known[2] for p in hostfacts.processes(self.identity)):
            return Unit(known[0][:-8], known[1], f"/lib/systemd/system/{known[0]}", known[2])
        if key in _DONE_AT_BOOT:
            return Unit(key, _DONE_AT_BOOT[key], f"/lib/systemd/system/{key}.service", "", "")
        return None

    def _main_process(self, unit: Unit):
        """The unit's own process, or None while it is stopped."""
        if unit.process:
            return self._process_named(unit.process)
        return next((p for p, _when, name in reversed(self.shell.machine.launched)
                     if name == unit.key and p.pid not in self.shell.machine.killed), None)

    def _enabled(self, unit: Unit) -> bool:
        return self.shell.machine.boots.get(unit.key, unit.path.startswith("/lib/"))

    def _active(self, unit: Unit) -> bool:
        if unit.key in _DONE_AT_BOOT:
            return unit.key not in self.shell.machine.stopped
        return self._main_process(unit) is not None

    def _when(self, moment: float) -> str:
        """``Fri 2026-08-14 23:26:55 EDT; 4 months 15 days ago``."""
        ago = max(0, int(time.time() + self.shell.machine.clock - moment))
        parts = [(ago // 31557600, "year"), (ago % 31557600 // 2629800, "month"), (ago % 2629800 // 604800, "week"),
                 (ago % 2629800 % 604800 // 86400, "day")]
        if ago >= 2629800:
            shown = " ".join(f"{n} {word}{'s' * (n != 1)}" for n, word in (
                (parts[0][0], "year"), (parts[1][0], "month"), (ago % 2629800 // 86400, "day")) if n)
            shown = " ".join(shown.split()[:4])
        elif ago >= 86400:
            weeks, days = ago // 604800, ago % 604800 // 86400
            shown = " ".join(f"{n} {word}{'s' * (n != 1)}" for n, word in ((weeks, "week"), (days, "day")) if n)
        elif ago >= 3600:
            shown = f"{ago // 3600}h {ago % 3600 // 60}min"
        else:
            shown = f"{ago // 60}min {ago % 60}s" if ago >= 60 else f"{ago}s"
        return f"{datetime.fromtimestamp(moment, self._tz()):%a %Y-%m-%d %H:%M:%S %Z}; {shown} ago"

    def _unit_status(self, name: str) -> tuple[str, int]:
        unit = self._unit(name)
        if unit is None:
            shown = name if "." in name else name + ".service"
            return err(f"Unit {shown} could not be found.\n"), 4
        machine, proc = self.shell.machine, self._main_process(unit)
        state = "masked" if unit.key in machine.masked else "enabled" if self._enabled(unit) else "disabled"
        loaded = "masked (Reason: Unit " + unit.key + ".service is masked.)" if state == "masked" else (
            f"loaded ({unit.path}; {state}; vendor preset: enabled)")
        head = f"● {unit.key}.service - {unit.description}\n     Loaded: {loaded}\n"
        if unit.key in _DONE_AT_BOOT and self._active(unit):
            return head + f"     Active: active (exited) since {self._when(self.identity.boot_time + 6)}\n", 0
        if proc is None:
            stopped = machine.stopped.get(unit.key)
            since = f" since {self._when(stopped)}" if stopped else ""
            return head + f"     Active: inactive (dead){since}\n", 3
        family = [p for p in self._processes() if p.pid == proc.pid or p.ppid == proc.pid]
        rows = [f"             {'└' if p is family[-1] else '├'}─{p.pid} {p.command}\n" for p in family]
        return (
            head
            + f"     Active: active (running) since {self._when(machine.since(proc, self.identity))}\n"
            f"   Main PID: {proc.pid} ({proc.name})\n"
            f"      Tasks: {len(family)} (limit: {self.identity.mem_kb // 860})\n"
            f"     Memory: {sum(p.rss for p in family) / 1024:.1f}M\n"
            f"     CGroup: /system.slice/{unit.key}.service\n" + "".join(rows)
        ), 0

    def _change_unit(self, verb: str, unit: Unit, shell) -> None:
        """Start or stop it, for real as far as anything here is."""
        machine = shell.machine
        running = self._main_process(unit)
        if verb in ("stop", "restart", "try-restart", "reload-or-restart", "force-reload", "kill"):
            if unit.process:
                machine.stop(self.identity, unit.process)
            elif running is not None:
                machine.kill([running.pid])
            machine.stopped[unit.key] = time.time()
            if verb == "try-restart" and running is None or verb in ("stop", "kill"):
                return
        elif running is not None or verb == "reload":
            return
        machine.stopped.pop(unit.key, None)
        if unit.process:
            machine.start(self.identity, unit.process, shell.spawn() + len(machine.restarted) * 7)
        elif unit.command:
            machine.launch(shell.spawn() + len(machine.launched) * 3, unit.command, "root", unit.key)

    def _cmd_systemctl(self, args, shell, username, is_root):
        machine = shell.machine
        words = [a for a in args if not a.startswith("-")]
        kind = next((a.split("=", 1)[1] for a in args if a.startswith("--type=")), "")
        kind = kind or next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-t"), "")
        words = [w for w in words if w != kind]
        verb, units = (words[0], words[1:]) if words else ("list-units", [])
        if verb == "status":
            if not units:
                return f"● {self.identity.hostname}\n    State: running\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: {self._when(self.identity.boot_time)}\n", 0
            answers = [self._unit_status(unit) for unit in units[:16]]
            return "\n".join(text for text, _status in answers), answers[-1][1]
        if verb in ("is-active", "is-enabled", "is-failed"):
            if not units:
                return err("Too few arguments.\n"), 1
            out, good = [], False
            for name in units[:16]:
                unit = self._unit(name)
                if verb == "is-enabled":
                    if unit is None:
                        out.append(err(f"Failed to get unit file state for {name if '.' in name else name + '.service'}: No such file or directory\n"))
                        continue
                    state = "masked" if unit.key in machine.masked else "enabled" if self._enabled(unit) else "disabled"
                    good = good or state == "enabled"
                else:
                    active = unit is not None and self._active(unit)
                    state, good = "active" if active else "inactive", good or active and verb == "is-active"
                out.append(state + "\n")
            quiet = "-q" in args or "--quiet" in args
            return "" if quiet else "".join(out), 0 if good else 3 if verb == "is-active" else 1
        if verb in ("list-units", "list-unit-files"):
            return self._list_units(verb, kind or ("service" if verb == "list-units" else ""), args, units), 0
        if verb == "is-system-running":
            return "running\n", 0
        if verb == "get-default":
            return "graphical.target\n", 0
        if verb == "list-timers":
            return self._timers(), 0
        if verb in ("cat", "show"):
            return self._show_unit(verb, units)
        if verb in ("daemon-reload", "daemon-reexec", "reset-failed", "reboot", "poweroff", "halt", "isolate", "default", "rescue"):
            if is_root and verb in ("reboot", "poweroff", "halt"):
                shell.rebooting = True
            denied = {"daemon-reload": "reload daemon", "daemon-reexec": "reload daemon"}.get(verb, verb)
            return ("", 0) if is_root else (err(f"Failed to {denied}: Interactive authentication required.\n"), 1)
        if verb not in _ACTIONS:
            return err(f"Unknown operation {verb}.\n"), 1
        if not units:
            return err("Too few arguments.\n"), 1
        out, status = [], 0
        for name in units[:32]:
            unit, shown = self._unit(name), name if "." in name else name + ".service"
            by_file = verb in ("enable", "disable", "reenable", "mask", "unmask")
            if not is_root:
                what = f"{verb} unit" if by_file else f"{verb} {shown}"
                return err(f"Failed to {what}: Interactive authentication required.\n" + ("" if by_file else _DENIED.format(shown))), 1
            if unit is None:
                out.append(err(
                    f"Unit {shown} does not exist, proceeding anyway.\n" if verb in ("mask", "unmask") else
                    f"Failed to {verb} unit: Unit file {shown} does not exist.\n" if by_file else
                    f"Failed to {verb} {shown}: Unit {shown} not {'loaded' if verb in ('stop', 'kill') else 'found'}.\n"))
                status = 0 if verb in ("mask", "unmask") else 1 if by_file else 5
                continue
            if by_file:
                out.append(self._switch(verb, unit, shell))
                if "--now" in args and verb in ("enable", "disable", "mask"):
                    self._change_unit("start" if verb == "enable" else "stop", unit, shell)
            elif unit.key in machine.masked and verb != "stop":
                out.append(err(f"Failed to {verb} {shown}: Unit {shown} is masked.\n"))
                status = 1
            else:
                self._change_unit(verb, unit, shell)
        return "".join(out), status

    def _switch(self, verb: str, unit: Unit, shell) -> str:
        machine, link = shell.machine, f"/etc/systemd/system/multi-user.target.wants/{unit.key}.service"
        if verb in ("mask", "unmask"):
            path = f"/etc/systemd/system/{unit.key}.service"
            if (unit.key in machine.masked) == (verb == "mask"):
                return ""
            (machine.masked.add if verb == "mask" else machine.masked.discard)(unit.key)
            return err(f"Created symlink {path} → /dev/null.\n" if verb == "mask" else f"Removed {path}.\n")
        said = ""
        if unit.key in _WITH_SCRIPT:
            said = (f"Synchronizing state of {unit.key}.service with SysV service script with /lib/systemd/systemd-sysv-install.\n"
                    f"Executing: /lib/systemd/systemd-sysv-install {verb} {unit.key}\n")
        before, wanted = self._enabled(unit), verb != "disable"
        machine.boots[unit.key] = wanted
        if before and not wanted:
            shell.remove_path(link, False)
            said += f"Removed {link}.\n"
        elif wanted and not before:
            shell.add_link(link, unit.path)
            said += f"Created symlink {link} → {unit.path}.\n"
        return err(said)

    def _timers(self) -> str:
        now = self._now().timestamp()
        rows = [("NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES")]
        for name, every, at in (("motd-news", 43200, 11000), ("apt-daily", 43200, 17500), ("systemd-tmpfiles-clean", 86400, 30000),
                                ("apt-daily-upgrade", 86400, 41000), ("logrotate", 86400, 64000), ("man-db", 86400, 64000),
                                ("e2scrub_all", 604800, 270000), ("fstrim", 604800, 345600)):
            last = max(now - (now - at) % every, self.identity.boot_time)

            def span(seconds: float) -> str:
                minutes = int(seconds // 60)
                return (f"{minutes // 1440} days" if minutes >= 2880 else "1 day " + f"{minutes % 1440 // 60}h" if minutes >= 1440
                        else f"{minutes // 60}h {minutes % 60}min" if minutes >= 60 else f"{minutes}min")

            shown = [f"{datetime.fromtimestamp(moment, self._tz()):%a %Y-%m-%d %H:%M:%S %Z}" for moment in (last + every, last)]
            rows.append((shown[0], span(last + every - now) + " left", shown[1], span(now - last) + " ago", f"{name}.timer", f"{name}.service"))
        rows[1:] = sorted(rows[1:], key=lambda row: row[0][4:])
        widths = [max(len(row[n]) for row in rows) for n in range(6)]
        return "".join(" ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() + "\n" for row in rows) + (
            f"\n{len(rows) - 1} timers listed.\nPass --all to see loaded but inactive timers, too.\n")

    def _known_units(self) -> list[Unit]:
        names = dict.fromkeys(name for name in (*_UNITS, *_DONE_AT_BOOT) if name not in ("sshd", "syslog"))
        for path in list(self.shell.files)[:4096]:
            found = re.fullmatch(r"/etc/systemd/system/([\w@.:-]+)\.service", path)
            if found:
                names[found.group(1)] = None
        return [u for u in (self._unit(n) for n in sorted(names)) if u is not None]

    def _list_units(self, verb: str, kind: str, args: list[str], patterns: list[str]) -> str:
        units = [u for u in self._known_units() if not kind or kind == "service"]
        if patterns:
            wanted = [re.compile(re.escape(p).replace(r"\*", ".*")) for p in patterns[:8]]
            units = [u for u in units if any(p.fullmatch(u.key + ".service") or p.fullmatch(u.key) for p in wanted)]
        bare = "--no-legend" in args
        if verb == "list-unit-files":
            rows = [(f"{u.key}.service", "masked" if u.key in self.shell.machine.masked else "enabled" if self._enabled(u) else "disabled")
                    for u in units]
            width = max([len("UNIT FILE"), *(len(r[0]) for r in rows)])
            body = "".join(f"{name:<{width}} {state:<15} enabled      \n" for name, state in rows)
            return body if bare else f"{'UNIT FILE':<{width}} STATE           VENDOR PRESET\n{body}\n{len(rows)} unit files listed.\n"
        if "--failed" in args:
            return ("  UNIT LOAD ACTIVE SUB DESCRIPTION\n0 loaded units listed. Pass --all to see loaded but inactive units, too.\n"
                    "To show all installed unit files use 'systemctl list-unit-files'.\n")
        states = {a.split("=", 1)[1] for a in args if a.startswith("--state=")}
        shown = []
        for unit in units:
            active = self._active(unit)
            sub = "exited" if active and unit.key in _DONE_AT_BOOT else "running" if active else "dead"
            if (active or "--all" in args or "-a" in args) and (not states or states & {sub, "active" if active else "inactive"}):
                shown.append((f"{unit.key}.service", "active" if active else "inactive", sub, unit.description))
        width = max([len("UNIT"), *(len(r[0]) for r in shown)])
        wide = max([len("ACTIVE"), *(len(r[1]) for r in shown)])
        body = "".join(f"  {name:<{width}} loaded {active:<{wide}} {sub:<7} {text}\n" for name, active, sub, text in shown)
        if bare:
            return body
        return (f"  {'UNIT':<{width}} LOAD   {'ACTIVE':<{wide}} SUB     DESCRIPTION\n{body}\n"
                "LOAD   = Reflects whether the unit definition was properly loaded.\n"
                "ACTIVE = The high-level unit activation state, i.e. generalization of SUB.\n"
                "SUB    = The low-level unit activation state, values depend on unit type.\n\n"
                f"{len(shown)} loaded units listed. Pass --all to see loaded but inactive units, too.\n"
                "To show all installed unit files use 'systemctl list-unit-files'.\n")

    def _show_unit(self, verb: str, units: list[str]) -> tuple[str, int]:
        if not units:
            return "", 0
        unit = self._unit(units[0])
        if unit is None:
            shown = units[0] if "." in units[0] else units[0] + ".service"
            return err(f"No files found for {shown}.\n") if verb == "cat" else "", 1 if verb == "cat" else 0
        if verb == "cat":
            return f"# {unit.path}\n" + (self.fs.read(unit.path, 65536) or b"").decode("utf-8", "surrogateescape"), 0
        proc = self._main_process(unit)
        return (f"Id={unit.key}.service\nNames={unit.key}.service\nDescription={unit.description}\nLoadState=loaded\n"
                f"ActiveState={'active' if self._active(unit) else 'inactive'}\nSubState={'running' if proc else 'dead'}\n"
                f"FragmentPath={unit.path}\nUnitFileState={'enabled' if self._enabled(unit) else 'disabled'}\n"
                f"MainPID={proc.pid if proc else 0}\n"), 0

    def _cmd_service(self, args, shell, username, is_root):
        if "--status-all" in args:
            names = [n for n in sorted(_WITH_SCRIPT) if self._unit(n) is not None]
            return "".join(f" [ {'+' if self._active(self._unit(n)) else '-'} ]  {n}\n" for n in names), 0
        words = [a for a in args if not a.startswith("-")]
        if len(words) < 2:
            return err("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n"), 1
        name, verb = words[0], words[1]
        unit = self._unit(name)
        if verb == "status":
            return self._unit_status(name)
        if unit is None:
            return err(f"{name}: unrecognized service\n" if verb not in _ACTIONS else
                       f"Failed to {verb} {name}.service: Unit {name}.service not {'loaded' if verb == 'stop' else 'found'}.\n"), 5 if verb in _ACTIONS else 1
        if verb not in _ACTIONS:
            return err(f"Usage: /etc/init.d/{name} {{start|stop|status|reload|force-reload|restart|try-restart}}\n"), 1
        return self._cmd_systemctl([verb, name], shell, username, is_root)

    # -- the daemons run by hand --------------------------------------------

    def _cmd_nginx(self, args, shell, username, is_root):
        i = self.identity
        if not self.fs.exists("/usr/sbin/nginx"):
            return self._not_installed("nginx")
        if args and args[0] in ("-h", "-?", "-V"):
            return recorded("nginx", "-V" if args[0] == "-V" else "-h") or ("", 0)
        if "-v" in args:
            return err(f"nginx version: {i.http_server}\n"), 0
        if not is_root:
            return err("nginx: [alert] could not open error log file: open() \"/var/log/nginx/error.log\" failed (13: Permission denied)\n"), 1
        if "-t" in args or "-T" in args:
            said = err("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
                       "nginx: configuration file /etc/nginx/nginx.conf test is successful\n")
            read = ["/etc/nginx/nginx.conf", "/etc/nginx/mime.types", *(f"/etc/nginx/{where}/{name}" for where in ("conf.d", "sites-enabled")
                                                                        for name, _entry in self.fs.listdir(f"/etc/nginx/{where}"))]
            return said + "".join(f"# configuration file {path}:\n{to_text(self.fs.read(path) or b'')}\n" for path in read
                                  if "-T" in args and self.fs.exists(path)), 0
        signal = args[args.index("-s") + 1] if "-s" in args[:-1] else ""
        running = self._process_named("nginx") is not None
        if signal and not running:
            return err('nginx: [error] open() "/run/nginx.pid" failed (2: No such file or directory)\n'), 1
        if signal in ("stop", "quit"):
            shell.machine.stop(i, "nginx")
        elif not signal and not running:
            shell.machine.start(i, "nginx", shell.spawn())
        elif not signal:
            busy = "".join(f"nginx: [emerg] bind() to {where}:80 failed (98: Address already in use)\n" for where in ("0.0.0.0", "[::]") for _ in range(5))
            return err(busy + "nginx: [emerg] still could not bind()\n"), 1
        return "", 0

    def _cmd_apache2(self, args, shell, username, is_root):
        if not self.fs.exists("/usr/sbin/apache2"):
            return self._not_installed("apache2")
        if "-v" in args:
            return f"Server version: {self.identity.http_server}\nServer built:   2023-03-08T17:32:01\n", 0
        return err("[core:warn] [pid 1] AH00111: Config variable ${APACHE_RUN_DIR} is not defined\n"), 1

    def _apache_switch(self, program, args, is_root):
        if not self.fs.exists("/usr/sbin/a2enmod"):
            return self._not_installed(program)
        return apache_switch.Switch(self.fs, program, is_root).run(args)

    def _cmd_a2enmod(self, args, shell, username, is_root):
        return self._apache_switch("a2enmod", args, is_root)

    def _cmd_a2dismod(self, args, shell, username, is_root):
        return self._apache_switch("a2dismod", args, is_root)

    def _cmd_a2ensite(self, args, shell, username, is_root):
        return self._apache_switch("a2ensite", args, is_root)

    def _cmd_a2dissite(self, args, shell, username, is_root):
        return self._apache_switch("a2dissite", args, is_root)

    def _cmd_a2enconf(self, args, shell, username, is_root):
        return self._apache_switch("a2enconf", args, is_root)

    def _cmd_a2disconf(self, args, shell, username, is_root):
        return self._apache_switch("a2disconf", args, is_root)

    def _cmd_apache2ctl(self, args, shell, username, is_root):
        if not self.fs.exists("/usr/sbin/apache2"):
            return self._not_installed("apache2ctl")
        if args[:1] in (["-v"], ["-t"], ["configtest"]):
            return self._cmd_apache2(["-v"], shell, username, is_root) if args[0] == "-v" else (err("Syntax OK\n"), 0)
        if args[:1] in (["-S"], ["-M"]):
            if args[0] == "-M":
                return "Loaded Modules:\n" + "".join(
                    [f" {name}_module (static)\n" for name in _BUILT_IN] + [f" {name}_module (shared)\n" for name in apache_switch.modules(self.fs)]), 0
            name = self.identity.fqdn
            return (f"VirtualHost configuration:\n*:80                   {name} (/etc/apache2/sites-enabled/000-default.conf:1)\n"
                    'ServerRoot: "/etc/apache2"\nMain DocumentRoot: "/var/www/html"\nMain ErrorLog: "/var/log/apache2/error.log"\n'
                    'Mutex default: dir="/var/run/apache2/" mechanism=default \nMutex mpm-accept: using_defaults\n'
                    'Mutex watchdog-callback: using_defaults\nMutex rewrite-map: using_defaults\nPidFile: "/var/run/apache2/apache2.pid"\n'
                    'Define: DUMP_VHOSTS\nDefine: DUMP_RUN_CFG\nUser: name="www-data" id=33\nGroup: name="www-data" id=33\n'), 0
        return self._cmd_systemctl([{"graceful": "reload"}.get(args[0], args[0]), "apache2"], shell, username, is_root) if args else ("", 0)

    def _cmd_vsftpd(self, args, shell, username, is_root):
        if not self.fs.exists("/usr/sbin/vsftpd"):
            return self._not_installed("vsftpd")
        if "-v" in args:
            return "vsftpd: version 3.0.3\n", 0
        return "500 OOPS: vsftpd: must be started as root (see run_as_launching_user option)\n" if not is_root else (
            "500 OOPS: could not bind listening IPv6 socket\n"), 1

    def _cmd_snap(self, args, shell, username, is_root):
        verb = args[0] if args else ""
        if verb == "list":
            return err("No snaps are installed yet. Try 'snap install hello-world'.\n"), 0
        if verb in ("version", "--version"):
            return ("snap    2.58+20.04\nsnapd   2.58+20.04\nseries  16\nubuntu  20.04\n"
                    f"kernel  {self.identity.kernel}\n"), 0
        if verb in ("install", "remove", "refresh"):
            if not is_root:
                return err("error: access denied (try with sudo)\n"), 1
            return ("All snaps up to date.\n", 0) if verb == "refresh" else (
                err(f"error: snap \"{args[1] if len(args) > 1 else ''}\" is not installed\n"), 1) if verb == "remove" else (
                err("error: unable to contact snap store\n"), 1)
        return recorded("snap") or ("", 0)

    def _not_installed(self, name: str) -> tuple[str, int]:
        return err(self.voice.command_not_found(name, True)), 127

    def _cmd_update_rc_d(self, args, shell, username, is_root):
        words = [a for a in args if not a.startswith("-")]
        if len(words) < 2:
            return err("usage: update-rc.d [-f] <basename> remove\n       update-rc.d [-f] <basename> defaults\n"
                       "       update-rc.d [-f] <basename> defaults-disabled\n       update-rc.d <basename> disable|enable [S|2|3|4|5]\n"), 1
        if not is_root:
            return err("update-rc.d: error: Permission denied\n"), 1
        if not self.fs.exists(f"/etc/init.d/{words[0]}") and words[1] != "remove":
            return err(f"update-rc.d: error: unable to read /etc/init.d/{words[0]}\n"), 1
        shell.machine.boots[words[0]] = words[1] not in ("remove", "disable")
        return "", 0

    # -- its name and its clock ----------------------------------------------

    def _rename(self, shell, name: str, for_good: bool) -> None:
        shell.machine.hostname = name
        self.identity = shell.machine.view(self.identity)
        shell.write_content("/proc/sys/kernel/hostname", f"{name}\n".encode(), False, OWN_OUTPUT)
        if for_good:
            shell.write_content("/etc/hostname", f"{name}\n".encode(), False, OWN_OUTPUT)

    def _cmd_hostname(self, args, shell, username, is_root):
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[a-zA-Z]+", a))
        if "f" in flags or "--fqdn" in args or "--long" in args:
            return self.identity.fqdn + "\n", 0
        if "I" in flags or "--all-ip-addresses" in args:
            return self.identity.ip + " \n", 0
        if "i" in flags or "--ip-address" in args:
            return "127.0.1.1\n", 0
        if "d" in flags or "--domain" in args:
            return self.identity.domain + "\n", 0
        if "s" in flags or "--short" in args:
            return self.identity.hostname.split(".")[0] + "\n", 0
        names = [a for a in args if not a.startswith("-")]
        if "F" in flags and names:
            names = (self.fs.read(self._path(names[0])) or b"").decode("utf-8", "replace").split()[:1]
        if names:
            if not is_root:
                return err("hostname: you must be root to change the host name\n"), 1
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,62}[A-Za-z0-9])?", names[0]):
                return err("hostname: the specified hostname is invalid\n" if len(names[0]) < 64 else "hostname: name too long\n"), 1
            self._rename(shell, names[0], False)
            return "", 0
        return self.identity.hostname + "\n", 0

    def _cmd_hostnamectl(self, args, shell, username, is_root):
        words = [a for a in args if not a.startswith("-")]
        if words[:1] in (["set-hostname"], ["hostname"]) and len(words) > 1:
            if not is_root:
                return err("Could not set property: Interactive authentication required.\n"), 1
            name = re.sub(r"[^A-Za-z0-9.-]", "", words[1])[:64]
            if name:
                self._rename(shell, name, True)
            return "", 0
        if words and words[0] != "status":
            return ("", 0) if words[0].startswith("set-") else (err(f"Unknown operation {words[0]}\n"), 1)
        i = self.identity
        _product, _vendor, hypervisor = hostfacts.platform_facts(i)
        kept = (self.fs.read("/etc/hostname") or b"").decode("utf-8", "replace").strip() or i.hostname
        transient = f"Transient hostname: {i.hostname}\n" if kept != i.hostname else ""
        return (
            f"   Static hostname: {kept}\n{transient}"
            "         Icon name: computer-vm\n"
            "           Chassis: vm\n"
            f"        Machine ID: {i.machine_id}\n"
            f"           Boot ID: {hostfacts.seeded_uuid(i, f'boot-id:{int(i.boot_time)}').replace('-', '')}\n"
            f"    Virtualization: {hypervisor.lower()}\n"
            f"  Operating System: Ubuntu {i.os_version} LTS\n"
            f"            Kernel: Linux {i.kernel}\n"
            "      Architecture: x86-64\n"
        ), 0

    def _cmd_timedatectl(self, args, shell, username, is_root):
        words = [a for a in args if not a.startswith("-")]
        verb = words[0] if words else "status"
        if verb == "list-timezones":
            import zoneinfo

            return "\n".join(sorted(z for z in zoneinfo.available_timezones() if "/" in z and not z.startswith(("Etc/", "posix", "right")))) + "\n", 0
        if verb.startswith("set-"):
            if not is_root:
                return err("Failed to set time zone: Interactive authentication required.\n"), 1
            value = " ".join(words[1:])
            if verb == "set-timezone":
                from zoneinfo import ZoneInfo

                try:
                    ZoneInfo(value)
                except Exception:
                    return err(f"Failed to set time zone: Invalid or not installed time zone '{value[:64]}'\n"), 1
                shell.machine.timezone = value
            elif verb == "set-time":
                if "systemd-timesyn" in {p.name for p in self._processes()}:
                    return err("Failed to set time: Automatic time synchronization is enabled\n"), 1
                moment = moment_of(value, False, self._tz())
                if moment is None:
                    return err(f"Failed to parse time specification '{value[:64]}': Invalid argument\n"), 1
                shell.machine.clock = moment - time.time()
            elif verb == "set-ntp" and value.lower() in ("0", "no", "false", "off"):
                shell.machine.stop(self.identity, "systemd-timesyn")
            return "", 0
        now = self._now()
        utc = now.astimezone(timezone.utc)
        synced = self._process_named("systemd-timesyn") is not None
        return (f"               Local time: {now:%a %Y-%m-%d %H:%M:%S %Z}\n           Universal time: {utc:%a %Y-%m-%d %H:%M:%S} UTC\n"
                f"                 RTC time: {utc:%a %Y-%m-%d %H:%M:%S}     \n"
                f"                Time zone: {shell.machine.timezone or self.identity.timezone} ({now:%Z, %z})\n"
                f"System clock synchronized: {'yes' if synced and not shell.machine.clock else 'no'}\n"
                f"              NTP service: {'active' if synced else 'inactive'}\n          RTC in local TZ: no\n"), 0

    # -- the firewall ----------------------------------------------------------

    _CHAINS = {"filter": ("INPUT", "FORWARD", "OUTPUT"), "nat": ("PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"),
               "mangle": ("PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"), "raw": ("PREROUTING", "OUTPUT")}

    def _cmd_ip6tables(self, args, shell, username, is_root):
        # Kept apart from IPv4's: what is done to one does not show in the other.
        return self._firewall(args, shell, is_root, "ip6tables", "6:")

    def _cmd_iptables(self, args, shell, username, is_root):
        return self._firewall(args, shell, is_root, "iptables", "")

    def _firewall(self, args, shell, is_root, tool: str, mark: str):
        words = [a for a in args if a not in ("-w", "--wait")]
        name = "filter"
        for position, word in enumerate(words):
            if word in ("-t", "--table") and position + 1 < len(words):
                name = words[position + 1]
                del words[position:position + 2]
                break
        if not is_root:
            return err(f"{tool} v1.8.4 (legacy): can't initialize {tool} table `{name}': Permission denied (you must be root)\n"
                       f"Perhaps {tool} or your kernel needs to be upgraded.\n"), 4
        if name not in self._CHAINS:
            return err(f"{tool} v1.8.4 (legacy): can't initialize {tool} table `{name[:32]}': Table does not exist (do you need to insmod?)\n"
                       f"Perhaps {tool} or your kernel needs to be upgraded.\n"), 3
        machine, table = shell.machine, mark + name
        chains = [*self._CHAINS[name], *(chain for where, chain in machine.chains if where == table)]
        long = {"--append": "-A", "--insert": "-I", "--delete": "-D", "--flush": "-F", "--list": "-L", "--list-rules": "-S",
                "--policy": "-P", "--new-chain": "-N", "--delete-chain": "-X", "--check": "-C", "--replace": "-R", "--zero": "-Z"}
        at = next((i for i, w in enumerate(words) if w in long or re.fullmatch(r"-(?:[AIDFLSPNXCRZ]|[nvx]+L|L[nvx]+)", w)), None)
        if at is None:
            return err(f"{tool} v1.8.4 (legacy): no command specified\nTry `{tool} -h' or '{tool} --help' for more information.\n"), 2
        verb = long.get(words[at], "-L" if "L" in words[at] and len(words[at]) > 2 else words[at])
        rest = words[:at] + words[at + 1:]
        chain = rest.pop(0) if rest and not rest[0].startswith("-") else ""
        if chain and chain not in chains and verb != "-N":
            return err(f"{tool}: No chain/target/match by that name.\n"), 1
        if verb in ("-L", "-S"):
            shown = [chain] if chain else chains
            if verb == "-S":
                heads = [f"-P {c} {machine.policies.get((table, c), 'ACCEPT')}\n" if c in self._CHAINS[name] else f"-N {c}\n" for c in shown]
                return "".join(heads) + "".join(f"-A {c} {rule}\n" for c in shown for rule in machine.rules.get((table, c), [])), 0
            return "\n".join(self._chain(table, c, c in self._CHAINS[name], "--line-numbers" in args, "n" in words[at] or "-n" in args) for c in shown), 0
        if verb == "-F":
            for one in [chain] if chain else chains:
                machine.rules.pop((table, one), None)
        elif verb == "-P" and rest[:1] in (["ACCEPT"], ["DROP"]):
            machine.policies[table, chain] = rest[0]
        elif verb == "-P":
            return err(f"{tool}: Bad policy name. Run `dmesg' for more information.\n"), 1
        elif verb == "-N":
            if chain in chains:
                return err(f"{tool}: Chain already exists.\n"), 1
            if chain and len(machine.chains) < 64:
                machine.chains.append((table, chain))
        elif verb == "-X":
            machine.chains = [c for c in machine.chains if c[0] != table or chain and c[1] != chain]
        elif verb in ("-A", "-I", "-D", "-C", "-R"):
            rules = machine.rules.setdefault((table, chain), [])
            number = int(rest.pop(0)[:5]) if rest and rest[0].isdecimal() else None
            rule = self._rule(rest)
            if verb == "-D" and number is not None and not rest:
                if not 0 < number <= len(rules):
                    return err(f"{tool}: Index of deletion too big.\n"), 1
                del rules[number - 1]
            elif verb in ("-D", "-C"):
                if rule not in rules:
                    return err(f"{tool}: Bad rule (does a matching rule exist in that chain?).\n"), 1
                if verb == "-D":
                    rules.remove(rule)
            elif sum(len(r) for r in machine.rules.values()) < MAX_RULES:
                target = re.search(r"-j (\S+)", rule)
                if target and target.group(1) not in chains and target.group(1) not in (
                        "ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "REDIRECT", "DNAT", "SNAT", "MASQUERADE", "MARK", "TCPMSS", "NFLOG", "CT"):
                    return err(f"{tool} v1.8.4 (legacy): Couldn't load target `{target.group(1)[:32]}':No such file or directory\n\n"
                               f"Try `{tool} -h' or '{tool} --help' for more information.\n"), 2
                rules.insert(len(rules) if verb == "-A" else (number or 1) - 1, rule)
        return "", 0

    @staticmethod
    def _rule(words: list[str]) -> str:
        """A rule as ``iptables -S`` would write it back."""
        short = {"--protocol": "-p", "--proto": "-p", "--source": "-s", "--src": "-s", "--destination": "-d", "--dst": "-d",
                 "--jump": "-j", "--in-interface": "-i", "--out-interface": "-o", "--match": "-m",
                 "--destination-port": "--dport", "--source-port": "--sport"}
        words = [short.get(w, w)[:256] for w in words[:64]]
        parts: dict[str, list[str]] = {"-s": [], "-d": [], "-i": [], "-o": [], "-p": [], "": [], "-j": []}
        position, negated = 0, ""
        while position < len(words):
            word = words[position]
            position += 1
            if word == "!":
                negated = "! "
                continue
            values = []
            while position < len(words) and not words[position].startswith("-") and words[position] != "!":
                values.append(words[position])
                position += 1
            if word in ("-s", "-d") and values and "/" not in values[0]:
                values[0] += "/32"
            if word == "-j":
                parts["-j"] = [" ".join([word, *values, *words[position:]])]
                break
            parts[word if word in parts else ""].append(negated + " ".join([word, *values]))
            negated = ""
        protocol = next((p.split()[-1] for p in parts["-p"]), "")
        if any("--dport" in p or "--sport" in p for p in parts[""]) and protocol and f"-m {protocol}" not in parts[""]:
            parts[""].insert(0, f"-m {protocol}")
        return " ".join(piece for kind in parts.values() for piece in kind)

    def _chain(self, table: str, chain: str, built_in: bool, numbers: bool, numeric: bool) -> str:
        machine, anywhere = self.shell.machine, "0.0.0.0/0" if numeric else "anywhere"

        def service(port: str) -> str:
            known = None if numeric or not port.isdecimal() else re.search(
                rf"^(\S+)\s+{port}/", (self.fs.read("/etc/services") or b"").decode("utf-8", "replace"), re.M)
            return known.group(1) if known else port

        said = f"policy {machine.policies.get((table, chain), 'ACCEPT')}" if built_in else "0 references"
        lines = [f"Chain {chain} ({said})", ("num  " if numbers else "") + "target     prot opt source               destination         "]
        for number, rule in enumerate(machine.rules.get((table, chain), []), 1):
            def value(option: str, otherwise: str) -> str:
                found = re.search(rf"(! )?(?:^|\s){option} (\S+)", rule)
                return ("!" if found.group(1) else "") + found.group(2).removesuffix("/32") if found else otherwise

            protocol = value("-p", "all")
            extra = "".join(f" {name}:{service(found)}" for name, option in (("spt", "--sport"), ("dpt", "--dport"))
                            for found in re.findall(rf"{option} (\S+)", rule))
            extra = f"{protocol}{extra}" if extra else ""
            for pattern, text in ((r"--state (\S+)", "state {}"), (r"--ctstate (\S+)", "ctstate {}"), (r"--string (\S+)", "STRING match  \"{}\""),
                                  (r"--to-ports? (\S+)", "redir ports {}"), (r"--dports (\S+)", "multiport dports {}")):
                found = re.search(pattern, rule)
                extra += f"{' ' if extra else ''}{text.format(found.group(1))}" if found else ""
            target = value("-j", "")
            if target == "REJECT":
                extra += f"{' ' if extra else ''}reject-with icmp-port-unreachable"
            lines.append((f"{number:<5}" if numbers else "") + f"{target:<10} {protocol:<4} --  {value('-s', anywhere):<20} "
                         f"{value('-d', anywhere):<20}" + (f" {extra}" if extra else ""))
        return "\n".join(lines) + "\n"

    def _cmd_iptables_save(self, args, shell, username, is_root):
        if not is_root:
            return err("iptables-save v1.8.4 (legacy): Cannot initialize: Permission denied (you must be root)\n"), 1
        tables = sorted({t for t, _c in (*shell.machine.rules, *shell.machine.policies, *shell.machine.chains) if ":" not in t})
        out = []
        for name in tables:
            now = f"{self._now():%a %b %e %H:%M:%S %Y}"
            own = [c for t, c in shell.machine.chains if t == name]
            out.append(f"# Generated by iptables-save v1.8.4 on {now}\n*{name}\n")
            out += [f":{c} {shell.machine.policies.get((name, c), 'ACCEPT')} [0:0]\n" for c in self._CHAINS[name]] + [f":{c} - [0:0]\n" for c in own]
            out += [f"-A {c} {rule}\n" for c in (*self._CHAINS[name], *own) for rule in shell.machine.rules.get((name, c), [])]
            out.append(f"COMMIT\n# Completed on {now}\n")
        return "".join(out), 0

    def _cmd_ufw(self, args, shell, username, is_root):
        if not is_root:
            return err("ERROR: You need to be root to run this script\n"), 1
        words = [a for a in args if not a.startswith("-")]
        machine, verb = shell.machine, words[0] if words else ""
        if verb == "status":
            if not machine.firewall:
                return "Status: inactive\n", 0
            rules = machine.rules.get(("ufw", "user"), [])
            head = "Status: active\n"
            return head + ("\nTo                         Action      From\n--                         ------      ----\n" + "".join(
                f"{r.split(' ', 1)[1]:<26} {r.split(' ', 1)[0].upper():<11} Anywhere                  \n" for r in rules) + "\n" if rules else ""), 0
        if verb == "enable":
            machine.firewall = True
            return "Firewall is active and enabled on system startup\n", 0
        if verb == "disable":
            machine.firewall = False
            return "Firewall stopped and disabled on system startup\n", 0
        if verb in ("allow", "deny", "reject", "limit") and len(words) > 1:
            port = next((w for w in reversed(words[1:]) if re.fullmatch(r"\d+(?:[:/]\w+)*", w)), words[-1])[:32]
            rules = machine.rules.setdefault(("ufw", "user"), [])
            if len(rules) < MAX_RULES:
                rules.append(f"{verb} {port}")
            return ("Rule added\nRule added (v6)\n" if machine.firewall else "Rules updated\nRules updated (v6)\n"), 0
        if verb == "reload":
            return "Firewall reloaded\n" if machine.firewall else "Firewall not enabled (skipping reload)\n", 0
        if verb == "reset":
            machine.rules.pop(("ufw", "user"), None)
            machine.firewall = False
            return "", 0
        return err("ERROR: not enough args\n" if not words else "ERROR: Invalid syntax\n"), 1
