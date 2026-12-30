"""The commands that change who has an account here.

A visitor who adds a user checks that it worked: ``id bob``, ``grep bob
/etc/passwd``, ``su - bob``. These keep the session's own copies of
``/etc/passwd``, ``/etc/group`` and ``/etc/shadow``, which every command that
asks about accounts reads, so the answer is the same wherever it is looked
for. The wording is Ubuntu 20.04's, asked of the real programs.
"""

from __future__ import annotations

import random
import re
import time
from datetime import datetime
from typing import Optional

from honeypot.core import streams, unix_crypt
from honeypot.core.program_texts import recorded
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile
from honeypot.core.streams import err

_LOGIN = re.compile(r"[a-z_][a-z0-9_-]*\$?")
MAX_ROWS = 500


class AccountCommands:
    """Mixin for :class:`~.commands.CommandEmulator`; see the module docstring."""

    # -- the three files ---------------------------------------------------

    def _rows(self, name: str) -> list[list[str]]:
        text = (self.fs.read(f"/etc/{name}") or b"").decode("utf-8", "surrogateescape")
        size = {"passwd": 7, "group": 4, "shadow": 9}[name]
        return [row.split(":") for row in text.splitlines() if row.count(":") == size - 1]

    def _save_accounts(self, name: str, rows: list[list[str]]) -> None:
        text = "".join(":".join(row) + "\n" for row in rows[-MAX_ROWS * 4:])
        mode = self.fs.lookup(f"/etc/{name}")
        self.shell.write_content(f"/etc/{name}", text.encode("utf-8", "surrogateescape"), False, OWN_OUTPUT)
        if mode is not None:
            held = self.shell.attributes_of(f"/etc/{name}")
            held.mode, held.owner, held.group = mode.mode, "root", mode.group

    def _account(self, name: str) -> Optional[list[str]]:
        return next((row for row in self._rows("passwd") if row[0] == name), None)

    def _accounts(self) -> list[tuple[str, int, str, str]]:
        """Every account with a shell to log in to: (name, uid, home, shell)."""
        return [(row[0], int(row[2]), row[5], row[6]) for row in self._rows("passwd")
                if row[2].isdecimal() and int(row[2]) >= 1000 and row[0] != "nobody"]

    @staticmethod
    def _today() -> str:
        return str(int(time.time() // 86400))

    @staticmethod
    def _free(rows: list[list[str]], start: int, step: int = 1) -> int:
        """The next number useradd gives out: after the highest in its range."""
        used = {int(row[2]) for row in rows if row[2].isdecimal()}
        inside = [n for n in used if (1000 <= n < 60000 if step > 0 else 100 <= n < 1000)]
        number = max(inside, default=start - 1) + 1 if step > 0 else start
        while number in used:
            number += step
        return number

    def _set_password(self, name: str, password: Optional[str], hashed: Optional[str] = None) -> None:
        if hashed is None and password is not None:
            salt = "".join(random.choices(unix_crypt.ALPHABET, k=16))
            hashed = unix_crypt.crypt(password, salt)
            if len(self.shell.passwords) < MAX_ROWS:
                # So that whoever comes with it later, from anywhere, gets in.
                self.shell.passwords[name] = password[:256]
        rows = self._rows("shadow")
        for row in rows:
            if row[0] == name:
                row[1], row[2] = hashed or "", self._today()
        self._save_accounts("shadow", rows)

    def password_is(self, name: str, password: str) -> bool:
        """Whether ``password`` is the one set for ``name`` in this session."""
        row = next((r for r in self._rows("shadow") if r[0] == name), None)
        return row is not None and unix_crypt.matches(password, row[1])

    def _account_usage(self, tool: str, before: str = "", status: int = 2):
        text = (recorded(tool, "--help") or ("", 0))[0]
        return err(before + streams.plain(text)), status

    # -- adding ------------------------------------------------------------

    def _add_account(self, name: str, *, uid: Optional[int] = None, gid: Optional[int] = None, home: str = "",
                     comment: str = "", login_shell: str = "/bin/sh", hashed: str = "!", system: bool = False,
                     make_home: bool = False, extra: tuple = ()) -> tuple[int, int]:
        people, groups, secrets = self._rows("passwd"), self._rows("group"), self._rows("shadow")
        if uid is None:
            uid = self._free([*people, *groups], 999, -1) if system else self._free([*people, *groups], 1000)
        if gid is None:
            gid = uid if not any(row[2] == str(uid) for row in groups) else self._free(groups, 1000)
            groups.append([name, "x", str(gid), ""])
        for row in groups:
            if row[0] in extra or row[2] in extra:
                row[3] = ",".join(filter(None, [*row[3].split(","), name]))
        home = home or f"/home/{name}"
        people.append([name, "x", str(uid), str(gid), comment, home, login_shell])
        secrets.append([name, hashed, self._today(), *(["", "", "", "", "", ""] if system else ["0", "99999", "7", "", "", ""])])
        for file, rows in (("passwd", people), ("group", groups), ("shadow", secrets)):
            self._save_accounts(file, rows)
        if make_home and not self.fs.exists(home):
            self._make_home(home, name)
        return uid, gid

    def _make_home(self, home: str, name: str) -> None:
        self.shell.add_dir(home)
        for path, mode in ((home, 0o755), *((f"{home}/{file}", 0o644) for file in (".bash_logout", ".bashrc", ".profile"))):
            if path != home:
                text = next((d for d in (self.fs.read(f"{place}/{path.rpartition('/')[2]}") for place in (
                    "/etc/skel", *(a[2] for a in self._accounts()))) if d), b"")
                self.shell.add_file(path, DroppedFile(name=path.rpartition("/")[2], size=len(text)))
                self.shell.write_content(path, text, False, OWN_OUTPUT)
            held = self.shell.attributes_of(path)
            held.mode, held.owner, held.group = mode, name, name

    def has_account(self, name: str) -> bool:
        return self._account(name) is not None

    def set_login_shell(self, name: str, path: str) -> None:
        rows = self._rows("passwd")
        for row in rows:
            if row[0] == name:
                row[6] = path
        self._save_accounts("passwd", rows)

    def _refused(self, tool: str, file: str = "passwd"):
        return err(f"{tool}: Permission denied.\n{tool}: cannot lock /etc/{file}; try again later.\n"), 1

    def _cmd_useradd(self, args, shell, username, is_root):
        flags, values, names = self._split_flags(args, "bcdefgGkKpRPsuZ")
        long = {"comment": "c", "home-dir": "d", "home": "d", "gid": "g", "groups": "G", "password": "p", "shell": "s", "uid": "u"}
        operands, position = [], 0
        while position < len(args):
            option, equals, value = args[position].partition("=")
            if option.startswith("--"):
                if option[2:] in long:
                    if not equals and position + 1 < len(args):
                        position += 1
                        value = args[position]
                    values[long[option[2:]]] = value
                    names = [n for n in names if n != value]
                flags += {"create-home": "m", "no-create-home": "M", "system": "r", "non-unique": "o", "no-user-group": "N"}.get(option[2:], "")
            position += 1
        operands = names
        if "h" in flags or "--help" in args:
            return streams.plain(self._account_usage("useradd")[0]), 0
        wrong = next((f for f in flags if f not in "DhlmMNorU"), None)
        if wrong:
            return self._account_usage("useradd", f"useradd: invalid option -- '{wrong}'\n")
        if "D" in flags and not operands:
            return "GROUP=100\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\n", 0
        if len(operands) != 1:
            return self._account_usage("useradd")
        name = operands[0]
        if not _LOGIN.fullmatch(name) or len(name) > 32:
            return err(f"useradd: invalid user name '{name}'\n"), 3
        if not is_root:
            return self._refused("useradd")
        people, groups = self._rows("passwd"), self._rows("group")
        if any(row[0] == name for row in people):
            return err(f"useradd: user '{name}' already exists\n"), 9
        extra = tuple(g for g in values.get("G", "").split(",") if g)
        for wanted in (*extra, *([values["g"]] if "g" in values else [])):
            if not any(wanted in (row[0], row[2]) for row in groups):
                return err(f"useradd: group '{wanted}' does not exist\n"), 6
        uid = values.get("u")
        if uid is not None and not re.fullmatch(r"\d{1,9}", uid):
            return err(f"useradd: invalid user ID '{uid}'\n"), 3
        if uid is not None and "o" not in flags and any(row[2] == str(int(uid)) for row in people):
            return err(f"useradd: UID {uid} is not unique\n"), 4
        gid = next((int(row[2]) for row in groups if "g" in values and values["g"] in (row[0], row[2])), 100 if "N" in flags else None)
        if gid is None and any(row[0] == name for row in groups):
            return err(f"useradd: group {name} exists - if you want to add this user to that group, use -g.\n"), 9
        self._add_account(
            name, uid=None if uid is None else int(uid), gid=gid, home=values.get("d", ""), comment=values.get("c", ""),
            login_shell=values.get("s", "/bin/sh"), hashed=values.get("p", "!"), system="r" in flags,
            make_home="m" in flags and "M" not in flags, extra=extra)
        if values.get("d") and "m" in flags and self.fs.exists(values["d"]) and values["d"] in ("/root", "/"):
            return err("useradd: warning: the home directory already exists.\nNot copying any file from skel directory into it.\n"), 0
        return "", 0

    def _cmd_adduser(self, args, shell, username, is_root):
        """The Debian script, as far as its questions, which modes asks."""
        said, code = self.adduser_first(args, is_root)
        return said, code

    def adduser_first(self, args: list[str], is_root: bool) -> tuple[str, int]:
        """Everything ``adduser`` does before it asks for a password.

        The status is -1 when there is something left to ask.
        """
        valued = ("--gecos", "--home", "--shell", "--uid", "--ingroup", "--gid", "--conf", "--firstuid", "--lastuid")
        values, names, position = {}, [], 0
        while position < len(args):
            option, equals, value = args[position].partition("=")
            if option in valued:
                if not equals and position + 1 < len(args):
                    position += 1
                    value = args[position]
                values[option] = value
            elif not option.startswith("-"):
                names.append(option)
            position += 1
        if not is_root:
            return err("adduser: Only root may add a user or group to the system.\n"), 1
        if len(names) not in (1, 2):
            return err("adduser: Only one or two names allowed.\n"), 1
        name = names[0]
        existing = self._account(name)
        if len(names) == 2:
            if existing is None:
                return err(f"adduser: The user `{name}' does not exist.\n"), 1
            groups = self._rows("group")
            row = next((r for r in groups if r[0] == names[1]), None)
            if row is None:
                return err(f"adduser: The group `{names[1]}' does not exist.\n"), 1
            if name in row[3].split(","):
                return f"The user `{name}' is already a member of `{names[1]}'.\n", 0
            row[3] = ",".join(filter(None, [*row[3].split(","), name]))
            self._save_accounts("group", groups)
            return f"Adding user `{name}' to group `{names[1]}' ...\nAdding user {name} to group {names[1]}\nDone.\n", 0
        if "--group" in args and "--system" not in args:
            return self._cmd_addgroup([name], self.shell, "root", True)
        if re.search(r"[^A-Za-z0-9_.@-]", name.rstrip("$")) or name.startswith("-"):
            return err("adduser: To avoid problems, the username should consist only of\nletters, digits, underscores, periods, "
                       "at signs and dashes, and not start with\na dash (as defined by IEEE Std 1003.1-2001). For compatibility "
                       "with Samba\nmachine accounts $ is also supported at the end of the username\n"), 1
        if not re.fullmatch(r"[a-z][-a-z0-9_]*\$?", name) and "--force-badname" not in args:
            return err("adduser: Please enter a username matching the regular expression configured\nvia the NAME_REGEX[_SYSTEM] "
                       "configuration variable.  Use the `--force-badname'\noption to relax this check or reconfigure NAME_REGEX.\n"), 1
        if existing is not None:
            return err(f"adduser: The user `{name}' already exists.\n"), 1
        home = values.get("--home") or f"/home/{name}"
        system, wants_home = "--system" in args, "--no-create-home" not in args
        gecos = values.get("--gecos")
        uid, gid = self._add_account(
            name, home=home, login_shell=values.get("--shell", "/usr/sbin/nologin" if system else "/bin/bash"),
            comment=",,," if gecos is None or gecos == "" else gecos, hashed="*", system=system,
            gid=65534 if system and "--group" not in args else None, make_home=wants_home)
        made = (f"Creating home directory `{home}' ...\n" + ("" if system else "Copying files from `/etc/skel' ...\n")
                if wants_home else f"Not creating home directory `{home}'.\n")
        if system:
            group = "nogroup" if "--group" not in args else name
            return (f"Adding system user `{name}' (UID {uid}) ...\nAdding new user `{name}' (UID {uid}) with group `{group}' ...\n"
                    + made), 0
        said = (f"Adding user `{name}' ...\nAdding new group `{name}' ({gid}) ...\n"
                f"Adding new user `{name}' ({uid}) with group `{name}' ...\n" + made)
        done = "--disabled-password" in args or "--disabled-login" in args
        return said, 0 if done and gecos is not None else -1

    def set_comment(self, name: str, comment: str) -> None:
        rows = self._rows("passwd")
        for row in rows:
            if row[0] == name:
                row[4] = comment.replace(":", "")
        self._save_accounts("passwd", rows)

    # -- changing and removing ---------------------------------------------

    def _cmd_usermod(self, args, shell, username, is_root):
        args = [{"--append": "-a", "--groups": "-G", "--lock": "-L", "--unlock": "-U", "--shell": "-s", "--password": "-p",
                 "--home": "-d", "--login": "-l", "--uid": "-u", "--gid": "-g", "--comment": "-c"}.get(a, a) for a in args]
        flags, values, names = self._split_flags(args, "cdefgGlpRPsuvVwWZ")
        if len(names) != 1:
            return self._account_usage("usermod")
        name = names[0]
        people, groups, secrets = self._rows("passwd"), self._rows("group"), self._rows("shadow")
        row = next((r for r in people if r[0] == name), None)
        if row is None:
            return err(f"usermod: user '{name}' does not exist\n"), 6
        if not flags and not values:
            return self._account_usage("usermod", "usermod: no options\n")
        wanted = [g for g in values.get("G", "").split(",") if g]
        for group in (*wanted, *([values["g"]] if "g" in values else [])):
            if not any(group in (r[0], r[2]) for r in groups):
                return err(f"usermod: group '{group}' does not exist\n"), 6
        if not is_root:
            return self._refused("usermod")
        secret = next((r for r in secrets if r[0] == name), None)
        if "G" in values:
            for r in groups:
                members = [m for m in r[3].split(",") if m and (m != name or "a" in flags)]
                if (r[0] in wanted or r[2] in wanted) and name not in members:
                    members.append(name)
                r[3] = ",".join(members)
        for flag, column in (("s", 6), ("d", 5), ("c", 4), ("u", 2)):
            if flag in values:
                row[column] = values[flag].replace(":", "")
        if "g" in values:
            row[3] = next(r[2] for r in groups if values["g"] in (r[0], r[2]))
        if secret is not None:
            if "p" in values:
                secret[1] = values["p"].replace(":", "")
            if "L" in flags and not secret[1].startswith("!"):
                secret[1] = "!" + secret[1]
            if "U" in flags:
                secret[1] = secret[1].removeprefix("!") or secret[1]
        if "l" in values:
            new = values["l"]
            if any(r[0] == new for r in people):
                return err(f"usermod: user '{new}' already exists\n"), 9
            row[0] = new
            if secret is not None:
                secret[0] = new
            for r in groups:
                r[3] = ",".join(new if m == name else m for m in r[3].split(","))
        for file, rows in (("passwd", people), ("group", groups), ("shadow", secrets)):
            self._save_accounts(file, rows)
        return "", 0

    def _drop_account(self, name: str) -> list[str]:
        row = self._account(name) or []
        self._save_accounts("passwd", [r for r in self._rows("passwd") if r[0] != name])
        self._save_accounts("shadow", [r for r in self._rows("shadow") if r[0] != name])
        groups = [r for r in self._rows("group") if not (r[0] == name and not r[3])]
        for r in groups:
            r[3] = ",".join(m for m in r[3].split(",") if m and m != name)
        self._save_accounts("group", groups)
        return row

    def _cmd_userdel(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 1:
            return self._account_usage("userdel")
        name = names[0]
        if self._account(name) is None:
            return err(f"userdel: user '{name}' does not exist\n"), 6
        if not is_root:
            return self._refused("userdel")
        if name in ("root", shell.username) and "-f" not in args:
            return err(f"userdel: user {name} is currently used by process {1 if name == 'root' else shell.pid}\n"), 8
        home = self._drop_account(name)[5]
        if any(a in ("-r", "--remove", "-rf", "-fr") for a in args):
            said = f"userdel: {name} mail spool (/var/mail/{name}) not found\n"
            if self.fs.is_dir(home) and home.startswith("/home/"):
                shell.remove_path(home, True)
            return err(said), 0
        return "", 0

    def _cmd_deluser(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if not is_root:
            return err("/usr/sbin/deluser: Only root may remove a user or group from the system.\n"), 1
        if not names:
            return err("Enter a user name to remove: "), 1
        name = names[0]
        if self._account(name) is None:
            return err(f"/usr/sbin/deluser: The user `{name}' does not exist.\n"), 2
        if len(names) > 1:
            groups = self._rows("group")
            row = next((r for r in groups if r[0] == names[1]), None)
            if row is None:
                return err(f"/usr/sbin/deluser: The group `{names[1]}' does not exist.\n"), 3
            members = row[3].split(",")
            if name not in members:
                return err(f"/usr/sbin/deluser: The user `{name}' is not a member of group `{names[1]}'.\n"), 6
            row[3] = ",".join(m for m in members if m != name)
            self._save_accounts("group", groups)
            return f"Removing user `{name}' from group `{names[1]}' ...\nDone.\n", 0
        home = self._drop_account(name)[5]
        said = ""
        if "--remove-home" in args and self.fs.is_dir(home):
            said = "Looking for files to backup/remove ...\nRemoving files ...\n"
            shell.remove_path(home, True)
        return said + f"Removing user `{name}' ...\nWarning: group `{name}' has no more members.\nDone.\n", 0

    def _cmd_groupadd(self, args, shell, username, is_root):
        flags, values, names = self._split_flags(args, "gKpRP")
        if len(names) != 1:
            return self._account_usage("groupadd")
        groups = self._rows("group")
        if any(r[0] == names[0] for r in groups):
            return ("", 0) if "f" in flags else (err(f"groupadd: group '{names[0]}' already exists\n"), 9)
        if not _LOGIN.fullmatch(names[0]):
            return err(f"groupadd: '{names[0]}' is not a valid group name\n"), 3
        if not is_root:
            return self._refused("groupadd", "group")
        gid = values.get("g") or str(self._free(groups, 999, -1) if "r" in flags else self._free(groups, 1000))
        self._save_accounts("group", [*groups, [names[0], "x", gid, ""]])
        return "", 0

    def _cmd_addgroup(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if len(names) == 2:
            return self._cmd_adduser(args, shell, username, is_root)
        if not is_root:
            return err("addgroup: Only root may add a user or group to the system.\n"), 1
        if len(names) != 1:
            return err("addgroup: Only one or two names allowed.\n"), 1
        groups = self._rows("group")
        if any(r[0] == names[0] for r in groups):
            return err(f"addgroup: The group `{names[0]}' already exists.\n"), 1
        gid = self._free(groups, 1000)
        self._save_accounts("group", [*groups, [names[0], "x", str(gid), ""]])
        return f"Adding group `{names[0]}' (GID {gid}) ...\nDone.\n", 0

    def _cmd_groupdel(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 1:
            return self._account_usage("groupdel")
        groups = self._rows("group")
        row = next((r for r in groups if r[0] == names[0]), None)
        if row is None:
            return err(f"groupdel: group '{names[0]}' does not exist\n"), 6
        if not is_root:
            return self._refused("groupdel", "group")
        owner = next((r[0] for r in self._rows("passwd") if r[3] == row[2]), None)
        if owner is not None:
            return err(f"groupdel: cannot remove the primary group of user '{owner}'\n"), 8
        self._save_accounts("group", [r for r in groups if r is not row])
        return "", 0

    def _cmd_delgroup(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if len(names) != 1:
            return self._cmd_deluser(args, shell, username, is_root)
        groups = self._rows("group")
        if not any(r[0] == names[0] for r in groups):
            return err(f"/usr/sbin/delgroup: The group `{names[0]}' does not exist.\n"), 3
        self._save_accounts("group", [r for r in groups if r[0] != names[0]])
        return f"Removing group `{names[0]}' ...\nDone.\n", 0

    def _cmd_gpasswd(self, args, shell, username, is_root):
        flags, values, names = self._split_flags(args, "adAM")
        verb = "a" if "a" in values else "d" if "d" in values else ""
        if not verb or len(names) != 1:
            return self._account_usage("gpasswd")
        name, groups = values[verb], self._rows("group")
        row = next((r for r in groups if r[0] == names[0]), None)
        if self._account(name) is None:
            return err(f"gpasswd: user '{name}' does not exist\n"), 3
        if row is None:
            return err(f"gpasswd: group '{names[0]}' does not exist in /etc/group\n"), 3
        if not is_root:
            return err("gpasswd: Permission denied.\n"), 1
        members = [m for m in row[3].split(",") if m]
        if verb == "d" and name not in members:
            return f"Removing user {name} from group {row[0]}\n" + err(f"gpasswd: user '{name}' is not a member of '{row[0]}'\n"), 3
        row[3] = ",".join([*members, *([name] if name not in members else [])] if verb == "a" else [m for m in members if m != name])
        self._save_accounts("group", groups)
        return f"{'Adding' if verb == 'a' else 'Removing'} user {name} {'to' if verb == 'a' else 'from'} group {row[0]}\n", 0

    # -- passwords ---------------------------------------------------------

    def passwd_target(self, args: list[str], username: str, is_root: bool) -> tuple[Optional[str], tuple[str, int]]:
        """Whose password ``passwd`` is to change, or what it says instead."""
        operands = [a for a in args if not a.startswith("-")]
        me = "root" if is_root else username or "user"
        name = operands[0] if operands else me
        if self._account(name) is None and name != me:
            return None, (err(f"passwd: user '{name}' does not exist\n"), 1)
        if not is_root and name != me:
            return None, (err(f"passwd: You may not view or modify password information for {name}.\n"), 1)
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-\w+", a))
        flags += "".join({"--lock": "l", "--unlock": "u", "--delete": "d", "--status": "S", "--expire": "e"}.get(a, "") for a in args)
        if "S" in flags:
            row = next((r for r in self._rows("shadow") if r[0] == name), None)
            if row is None:
                return None, ("", 0)
            state = "NP" if not row[1] else "L" if row[1][0] in "!*" else "P"
            when = datetime.fromtimestamp(int(row[2] or 0) * 86400).strftime("%m/%d/%Y")
            return None, (f"{name} {state} {when} {row[3] or -1} {row[4] or -1} {row[5] or -1} {row[6] or -1}\n", 0)
        if set(flags) & set("lude"):
            if not is_root:
                return None, (err("passwd: Permission denied.\n"), 1)
            rows = self._rows("shadow")
            for row in rows:
                if row[0] == name:
                    row[1] = ("!" + row[1].lstrip("!") if "l" in flags else "" if "d" in flags else
                              row[1].removeprefix("!") if "u" in flags else row[1])
                    row[2] = "0" if "e" in flags else row[2]
            self._save_accounts("shadow", rows)
            return None, ("passwd: password expiry information changed.\n", 0)
        return name, ("", 0)

    def _cmd_passwd(self, args, shell, username, is_root):
        name, answer = self.passwd_target(args, username, is_root)
        if name is None:
            return answer
        failed = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
        if self.stdin is None:
            return err(failed), 10
        # One line answers each prompt, and pam gives up when they run out.
        text = self._stdin_text()
        answers = text.split("\n")[:-1] if text.endswith("\n") else text.split("\n")
        answers = [a for a in answers if a or len(answers) > 1]
        said = ""
        if not is_root:
            said = f"Changing password for {name}.\nCurrent password: "
            if not answers or not self.password_is(name, answers[0]):
                return err(said + failed), 10
            answers = answers[1:]
        said += "New password: "
        if not answers:
            return err(said + "Password change aborted.\n" + failed), 10
        said += "Retype new password: "
        if len(answers) < 2:
            return err(said + "Password change aborted.\n" + failed), 10
        if answers[0] != answers[1]:
            return err(said + "Sorry, passwords do not match.\n" + failed), 10
        if not answers[0]:
            return err(said + "No password supplied\nNew password: Password change aborted.\n" + failed), 10
        self._set_password(name, answers[0])
        return err(said + "passwd: password updated successfully\n"), 0

    def _cmd_chpasswd(self, args, shell, username, is_root):
        entries = [e for e in (self._stdin_text() or "").split("\n") if e][:64]
        encrypted = any(a in ("-e", "--encrypted") for a in args)
        out = []
        for number, entry in enumerate(entries, start=1):
            name, colon, password = entry.partition(":")
            if not colon or not password:
                out.append(f"chpasswd: line {number}: missing new password")
            elif not is_root or self._account(name) is None:
                out.append(f"chpasswd: (user {name}) pam_chauthtok() failed, error:\n"
                           "Authentication token manipulation error\n"
                           f"chpasswd: (line {number}, user {name}) password not changed")
            else:
                self._set_password(name, None if encrypted else password, password.replace(":", "") if encrypted else None)
        return err(out), 1 if out else 0

    def _cmd_chage(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        name = names[-1] if names else ""
        row = next((r for r in self._rows("shadow") if r[0] == name), None)
        if not name:
            return self._account_usage("chage")
        if self._account(name) is None or row is None:
            return err(f"chage: user '{name}' does not exist in /etc/passwd\n"), 1
        if not is_root and name != username:
            return err("chage: Permission denied.\n"), 1
        if "-l" not in args and "--list" not in args:
            return "", 0
        when = datetime.fromtimestamp(int(row[2] or 0) * 86400).strftime("%b %d, %Y")
        facts = [("Last password change", "\t\t\t\t\t", when), ("Password expires", "\t\t\t\t\t", "never"),
                 ("Password inactive", "\t\t\t\t\t", "never"), ("Account expires", "\t\t\t\t\t\t", "never"),
                 ("Minimum number of days between password change", "\t\t", row[3] or "-1"),
                 ("Maximum number of days between password change", "\t\t", row[4] or "-1"),
                 ("Number of days of warning before password expires", "\t", row[5] or "-1")]
        return "".join(f"{label}{gap}: {value}\n" for label, gap, value in facts), 0
