"""``mysql``, ``mysqldump`` and ``mysqladmin`` against the server in ``mini_mysql``."""

from __future__ import annotations

import asyncio
import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

from honeypot.core import hostnet, mini_mysql, streams
from honeypot.core.commands_files import OWN_OUTPUT, to_text
from honeypot.core.honeytokens import get_honeytokens
from honeypot.core.program_texts import recorded
from honeypot.core.identity import get_identity
from honeypot.core.mini_mysql import MySQLError, Server
from honeypot.core.session import session_manager
from honeypot.core.shell_syntax import resolve_path
from honeypot.core.streams import err
from honeypot.core.terminal import Interrupted

if TYPE_CHECKING:
    from honeypot.core.modes import ModeHandler, _Line

PROGRAMS = ("mysql", "mysqldump", "mysqladmin", "mysqlshow")
MAX_STATEMENTS = 500
MAX_SCRIPT = 256 * 1024
#: Lines of one statement typed at the prompt: all are read again for each.
MAX_LINES = 400
_SOCKET = "/var/run/mysqld/mysqld.sock"
_VALUED = {"u": "user", "h": "host", "P": "port", "D": "database", "e": "execute", "S": "socket"}
_WORDS = {"N": "skip-column-names", "s": "silent", "B": "batch", "t": "table", "E": "vertical", "f": "force", "V": "version", "?": "help", "A": "no-auto-rehash",
          "d": "no-data"}
_HELP = {
    "mysql": mini_mysql.CLIENT + "Copyright (c) 2000, 2025, Oracle and/or its affiliates.\n\nOracle is a registered trademark of Oracle Corporation and/or its\n"
             "affiliates. Other names may be trademarks of their respective\nowners.\n\nUsage: mysql [OPTIONS] [database]\n",
    "mysqldump": "Usage: mysqldump [OPTIONS] database [tables]\nOR     mysqldump [OPTIONS] --databases [OPTIONS] DB1 [DB2 DB3...]\n"
                 "OR     mysqldump [OPTIONS] --all-databases [OPTIONS]\nFor more options, use mysqldump --help\n",
    "mysqladmin": f"mysqladmin  Ver {mini_mysql.VERSION} for Linux on x86_64 ((Ubuntu))\nCopyright (c) 2000, 2025, Oracle and/or its affiliates.\n\n"
                  "Administration program for the mysqld daemon.\nUsage: mysqladmin [OPTIONS] command command....\n"}
_COMMANDS = """
For information about MySQL products and services, visit:
   http://www.mysql.com/
For developer information, including the MySQL Reference Manual, visit:
   http://dev.mysql.com/
To buy MySQL Enterprise support, training, or other products, visit:
   https://shop.mysql.com/

List of all MySQL commands:
Note that all text commands must be first on line and end with ';'
?         (\\?) Synonym for `help'.
clear     (\\c) Clear the current input statement.
connect   (\\r) Reconnect to the server. Optional arguments are db and host.
delimiter (\\d) Set statement delimiter.
edit      (\\e) Edit command with $EDITOR.
ego       (\\G) Send command to mysql server, display result vertically.
exit      (\\q) Exit mysql. Same as quit.
go        (\\g) Send command to mysql server.
help      (\\h) Display this help.
nopager   (\\n) Disable pager, print to stdout.
notee     (\\t) Don't write into outfile.
pager     (\\P) Set PAGER [to_pager]. Print the query results via PAGER.
print     (\\p) Print current command.
prompt    (\\R) Change your mysql prompt.
quit      (\\q) Quit mysql.
rehash    (\\#) Rebuild completion hash.
source    (\\.) Execute an SQL script file. Takes a file name as an argument.
status    (\\s) Get status information from the server.
system    (\\!) Execute a system shell command.
tee       (\\T) Set outfile [to_outfile]. Append everything into given outfile.
use       (\\u) Use another database. Takes database name as argument.
charset   (\\C) Switch to another charset. Might be needed for processing binlog with multi-byte charsets.
warnings  (\\W) Show warnings after every statement.
nowarning (\\w) Don't show warnings after every statement.
resetconnection(\\x) Clean session context.
query_attributes Sets string parameters (name1 value1 name2 value2 ...) for the next query to pick up.
ssl_session_data_print Serializes the current SSL session data to stdout or file

For server side help, type 'help contents'

"""


@dataclass
class _Options:
    values: dict[str, str] = field(default_factory=dict)
    flags: set[str] = field(default_factory=set)
    operands: list[str] = field(default_factory=list)
    #: None when none was given, "" to be asked for one.
    password: Optional[str] = None
    asks: bool = False


def _parse(args: list[str], program: str) -> _Options:
    options, waiting = _Options(), list(args)
    while waiting:
        word = waiting.pop(0)
        if word.startswith("--") and len(word) > 2:
            name, equals, value = word[2:].partition("=")
            if name == "password":
                options.password, options.asks = value if equals else None, not equals
            elif equals:
                options.values[name] = value
            elif name in _VALUED.values() and waiting:
                options.values[name] = waiting.pop(0)
            else:
                options.flags.add(name)
        elif word.startswith("-") and len(word) > 1:
            letters = word[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter == "p":
                    options.password, options.asks, letters = letters or None, not letters, ""
                elif letter in _VALUED and not (program == "mysqldump" and letter in "eD"):
                    options.values[_VALUED[letter]] = letters or (waiting.pop(0) if waiting else "")
                    letters = ""
                elif program == "mysqldump" and letter in "AB":
                    options.flags.add({"A": "all-databases", "B": "databases"}[letter])
                else:
                    options.flags.add(_WORDS.get(letter, letter))
        else:
            options.operands.append(word)
    return options


def _from_file(line: "_Line", options: _Options) -> None:
    """User and password out of ``~/.my.cnf`` or the file named."""
    named = options.values.get("defaults-file") or options.values.get("defaults-extra-file")
    path = resolve_path(line.shell.cwd, named, line.shell.home) if named else posixpath.join(line.shell.home, ".my.cnf")
    text = to_text(line.fs.read(path) or b"") if line.fs.is_file(path) else ""
    section = re.search(r"(?ms)^\s*\[client\]\s*$(.*?)(?=^\s*\[|\Z)", text[:8192])
    for name, value in re.findall(r"(?m)^\s*(user|password|host)\s*=\s*[\"']?(.*?)[\"']?\s*$", section[1] if section else ""):
        if name == "password" and options.password is None and not options.asks:
            options.password = value
        elif name != "password":
            options.values.setdefault(name, value)


async def run(handler: "ModeHandler", line: "_Line", program: str, args: list[str], stdin: Optional[bytes], username: str, is_root: bool,
              to_terminal: bool) -> tuple[str, int]:
    from honeypot.core import foreground

    options = _parse(args, program)
    if "help" in options.flags:
        return _HELP.get(program) or (recorded(program, "--help") or ("",))[0], 0
    if "version" in options.flags:
        return mini_mysql.CLIENT.replace("mysql ", f"{program} ", 1), 0
    if program == "mysqldump" and not options.operands and "all-databases" not in options.flags or program == "mysqladmin" and not options.operands:
        return _HELP[program], 1
    _from_file(line, options)
    said = err(mini_mysql.INSECURE.replace("mysql:", f"{program}:", 1)) if options.password and not options.values.get("defaults-file") else ""
    account = options.values.get("user") or ("root" if is_root else username or "user")
    password = options.password or ""
    if options.asks:
        if line.tty is not None and not line.behind:
            password = await line.tty.line("Enter password: ", echo=False) or ""
            await foreground.typed_password(line, program, account, password)
        elif stdin is not None:
            first, _newline, stdin = stdin.partition(b"\n")
            password = to_text(first)
    try:
        host = options.values.get("host", "localhost")
        port = options.values.get("port", "")
        await _connect(handler, line, host, int(port[:5]) if port.isdecimal() else 3306, options.values.get("protocol", "").lower() == "tcp")
        machine = line.shell.machine
        server = Server(get_identity(), get_honeytokens(), machine.database)
        machine.database = server.store
    except MySQLError as wrong:
        return said + err(_failed(program, wrong)), 2 if program == "mysqldump" else 1
    try:
        server.login(account, password, "root" if is_root else username, host == "localhost" and options.values.get("protocol", "").lower() != "tcp")
        if program == "mysqldump":
            text, status = _dump(server, options)
            target = options.values.get("result-file")
            if target and not status:
                path = resolve_path(line.shell.cwd, target, line.shell.home)
                reason = handler._cannot_write(line, path)
                if reason:
                    return said + err(f"mysqldump: Can't create/write to file '{target}' (Errcode: 13 - {reason})\n"), 1
                line.shell.write_content(path, text.encode("utf-8", "surrogateescape"), False, OWN_OUTPUT)
                return said, 0
            return said + text, status
        if program == "mysqladmin":
            text, status = _administer(server, options, line)
            return said + text, status
        if program == "mysqlshow":
            return said + _overview(server, options.operands), 0
        named = options.values.get("database") or next(iter(options.operands), "")
        if named:
            server.use(named)
        if "execute" in options.values:
            text, status = await _script(handler, line, server, options.values["execute"], options, to_terminal)
            return said + text, status
        if stdin is None and line.tty is not None and line.direct and not line.behind:
            await line.tty.write((mini_mysql.INSECURE if said else "") + (mini_mysql.READING if named else "")
                                 + mini_mysql.BANNER.format(id=server.connection, version=mini_mysql.VERSION))
            return await _session(handler, line, server, options), 0
        text, status = await _script(handler, line, server, to_text((stdin or b"")[:MAX_SCRIPT]), options, to_terminal)
        return said + text, status
    except MySQLError as wrong:
        return said + err(_failed(program, wrong)), 2 if program == "mysqldump" else 1
    finally:
        server.close()
        if not server.store.connections and not server.store.changed and machine.database is server.store:
            machine.database = None


def _failed(program: str, wrong: MySQLError) -> str:
    if program == "mysqldump":
        return f"mysqldump: Got error: {wrong.code}: {wrong.text} when trying to connect\n"
    if program == "mysqlshow":
        return f"mysqlshow: {wrong.text}\n"
    if program == "mysqladmin":
        return f"mysqladmin: connect to server at 'localhost' failed\nerror: '{wrong.text}'\n" + (
            "Check that mysqld is running and that the socket: '/var/run/mysqld/mysqld.sock' exists!\n" if wrong.code == 2002 else "")
    return wrong.shown()


async def _connect(handler: "ModeHandler", line: "_Line", host: str, port: int, over_tcp: bool) -> None:
    from honeypot.core import foreground

    if host == "localhost" and not over_tcp:
        if not any(listener.port == 3306 for listener in line.shell.machine.listeners(get_identity())):
            raise MySQLError(2002, "HY000", f"Can't connect to local MySQL server through socket '{_SOCKET}' (2)")
        return
    reached = await foreground.connect(handler, line, host, port, "mysql", 60.0)
    if reached.outcome == hostnet.NO_NAME:
        raise MySQLError(2005, "HY000", f"Unknown MySQL server host '{host[:200]}' (-2)")
    if reached.outcome != hostnet.OPEN or reached.program != "mysqld":
        raise MySQLError(2003, "HY000", f"Can't connect to MySQL server on '{host[:200]}:{port}' ({111 if reached.outcome == hostnet.REFUSED else 113 if reached.outcome == hostnet.NO_HOST else 110})")


async def _statement(handler: "ModeHandler", line: "_Line", server: Server, sql: str) -> mini_mysql.Reply:
    started = time.perf_counter()
    try:
        reply = server.run(sql)
    finally:
        line.allowance.charge(time.perf_counter() - started)
        # Others get their turn between two statements.
        await asyncio.sleep(0)
    if reply.wait:
        await handler._wait(line, reply.wait)
    return reply


async def _script(handler: "ModeHandler", line: "_Line", server: Server, text: str, options: _Options, to_terminal: bool) -> tuple[str, int]:
    """``-e`` and statements from a file: tabs between columns, stops at the first mistake."""
    statements, left, _prompt = mini_mysql.split(text)
    if left.strip():
        statements.append((left, ";"))
    style = "vertical" if "vertical" in options.flags else "table" if "table" in options.flags or to_terminal and "batch" not in options.flags else "batch"
    header = not options.flags & {"skip-column-names"} and "silent" not in options.flags
    out, status, at = [], 0, 1
    for sql, ended in statements[:MAX_STATEMENTS]:
        at += sql[:len(sql) - len(sql.lstrip())].count("\n")
        if ended == "\\":
            word = sql[1:2]
            if word == "!":
                shown, _status = await _system(handler, line, sql[2:])
                out.append(shown)
            continue
        if sql.strip() and ("/*!" in sql or any(kind != "space" for kind, _text in mini_mysql.tokens(sql[:mini_mysql.MAX_STATEMENT]))):
            try:
                reply = await _statement(handler, line, server, sql)
                out.append(mini_mysql.shown(reply, "vertical" if ended == "\\G" else style, header, chatty=False))
            except MySQLError as wrong:
                out.append(err(wrong.shown(at)))
                status = 1
                if "force" not in options.flags:
                    break
        at += sql.strip().count("\n")
    return "".join(out), status


async def _system(handler: "ModeHandler", line: "_Line", command: str) -> tuple[str, int]:
    from honeypot.core.shell_voice import COMMAND, Voice

    return await handler._run_script(line, command.strip().encode("utf-8", "surrogateescape"), Voice("sh", COMMAND, dash=True), [],
                                     line.username, line.is_root, stdin=None)


async def _session(handler: "ModeHandler", line: "_Line", server: Server, options: _Options) -> str:
    """``mysql>``, until ``exit``."""
    tty, history, held = line.tty, [], ""
    assert tty is not None
    prompt = "    -> "
    while True:
        try:
            typed = await tty.line(prompt if held else "mysql> ", history=history, limit=mini_mysql.MAX_STATEMENT)
        except Interrupted:
            await tty.write("\n")
            held = ""
            continue
        if typed is None:
            await tty.write("Bye\n")
            return ""
        if typed.strip():
            history.append(typed)
            del history[:-200]
            await session_manager.record_command(line.session_id, typed[:4096], output="(typed into mysql)")
        command = typed.strip().rstrip(";").strip()
        first = command.split(None, 1)[0].lower() if command else ""
        if not held or first.startswith("\\") and first[1:2] in "q!hsu?.":
            answer = await _client_command(handler, line, server, first, command[len(first):].strip())
            if answer is None:
                await tty.write("Bye\n")
                return ""
            if answer is not False:
                await tty.write(str(answer))
                continue
        if len(held) + len(typed) > mini_mysql.MAX_STATEMENT or held.count("\n") >= MAX_LINES:
            held = ""
            await tty.write(MySQLError(1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes").shown())
            continue
        statements, held, prompt = mini_mysql.split(held + typed + "\n")
        for sql, ended in statements:
            if ended == "\\":
                answer = await _client_command(handler, line, server, sql[:2], sql[2:].strip())
                if answer is None:
                    await tty.write("Bye\n")
                    return ""
                await tty.write(str(answer or ""))
                continue
            try:
                reply = await _statement(handler, line, server, sql)
                await tty.write((mini_mysql.READING if reply.changed_database else "")
                                + mini_mysql.shown(reply, "vertical" if ended == "\\G" or "vertical" in options.flags else "table"))
            except MySQLError as wrong:
                await tty.write(wrong.shown() + ("" if wrong.code != 1065 else "No query specified\n") + "\n")
            except Interrupted:
                await tty.write("^C -- query aborted\nERROR 1317 (70100): Query execution was interrupted\n")


async def _client_command(handler: "ModeHandler", line: "_Line", server: Server, first: str, rest: str):
    """What the client does by itself. None to leave, False when it is for the server."""
    if first in ("exit", "quit", "\\q"):
        return None
    if first in ("help", "\\h", "?", "\\?"):
        return _COMMANDS if not rest else f"\nNothing found\nPlease try to run 'help contents' for a list of all accessible topics\n\n"
    if first in ("system", "\\!"):
        text, _status = await _system(handler, line, rest)
        return streams.plain(text)
    if first in ("use", "\\u"):
        try:
            server.use(rest.strip("`"))
        except MySQLError as wrong:
            return wrong.shown()
        return mini_mysql.READING + "Database changed\n"
    if first in ("status", "\\s"):
        up = int(max(1, time.time() - server.identity.boot_time))
        return (f"--------------\n{mini_mysql.CLIENT}\nConnection id:\t\t{server.connection}\nCurrent database:\t{server.database}\n"
                f"Current user:\t\t{server.user}@localhost\nSSL:\t\t\tNot in use\nCurrent pager:\t\tstdout\nUsing outfile:\t\t''\nUsing delimiter:\t;\n"
                f"Server version:\t\t{mini_mysql.VERSION} (Ubuntu)\nProtocol version:\t10\nConnection:\t\tLocalhost via UNIX socket\n"
                "Server characterset:\tutf8mb4\nDb     characterset:\tutf8mb4\nClient characterset:\tutf8mb4\nConn.  characterset:\tutf8mb4\n"
                f"UNIX socket:\t\t{_SOCKET}\nBinary data as:\t\tHexadecimal\nUptime:\t\t\t{up // 86400} days {up % 86400 // 3600} hours "
                f"{up % 3600 // 60} min {up % 60} sec\n\n{_figures(server)}--------------\n\n")
    if first in ("source", "\\."):
        path = resolve_path(line.shell.cwd, rest, line.shell.home)
        data = line.fs.read(path) if line.fs.is_file(path) else None
        if data is None:
            return f"ERROR: \nFailed to open file '{rest[:200]}', error: 2\n"
        text, _status = await _script(handler, line, server, to_text(data[:MAX_SCRIPT]), _Options(flags={"force", "table"}), True)
        return streams.plain(text)
    if first in ("clear", "\\c", "nopager", "notee", "rehash", "warnings", "nowarning", "\\w", "\\W", "\\#"):
        return "PAGER set to stdout\n" if first == "nopager" else ""
    return False


def _overview(server: Server, names: list[str]) -> str:
    """``mysqlshow``: the databases, the tables of one, or the columns of a table."""
    if len(names) > 1:
        server.use(names[0])
        shape = server.schemas.get(server.database, {})
        table = next((held for held in shape if held.lower() == names[1].lower()), None)
        if table is None:
            raise MySQLError(1146, "42S02", f"Cannot get record count for db: {names[0][:64]}, table: {names[1][:64]}: "
                             f"Table '{names[0][:64]}.{names[1][:64]}' doesn't exist")
        return f"Database: {names[0]}  Table: {table}\n" + mini_mysql.shown(server.run(f"show full columns from `{table}`"), "table", chatty=False)
    if names and not re.search(r"[*?%_]", names[0]):
        server.use(names[0])
        said, title = f"Database: {names[0]}\n", "Tables"
        rows = [row[0] for row in server.run("show tables").rows]
    else:
        said, title = f"Wildcard: {names[0]}\n" if names else "", "Databases"
        pattern = names[0].replace("*", "%").replace("?", "_").replace("'", "''") if names else "%"
        rows = [row[0] for row in server.run(f"show databases like '{pattern}'").rows]
    width = max([len(title), *map(len, rows)])
    before = (width - len(title)) // 2 + 1
    line = f"+{'-' * (width + 2)}+\n"
    return said + line + f"|{' ' * before}{title}{' ' * (width + 2 - before - len(title))}|\n" + line + "".join(f"| {row:<{width}} |\n" for row in rows) + line


def _figures(server: Server) -> str:
    up = int(max(1, time.time() - server.identity.boot_time))
    return (f"Uptime: {up}  Threads: 2  Questions: {up // 7}  Slow queries: 0  Opens: 214  Flush tables: 3  Open tables: 133  "
            f"Queries per second avg: {up // 7 / up:.3f}\n")


def _dump(server: Server, options: _Options) -> tuple[str, int]:
    everything = "all-databases" in options.flags
    named = everything or "databases" in options.flags
    databases = [name for name in server.databases() if name not in ("information_schema", "performance_schema", "sys")] if everything else (
        options.operands if named else options.operands[:1])
    found = []
    for name in databases:
        try:
            server.use(name)
        except MySQLError as wrong:
            return err(f"mysqldump: Got error: {wrong.code}: {wrong.text} when selecting the database\n"), 2
        found.append(server.database)
    tables = [] if named else options.operands[1:]
    missing = next((table for table in tables if table.lower() not in map(str.lower, server.schemas.get(found[0], {}))), None)
    if missing:
        return err(f'mysqldump: Couldn\'t find table: "{missing[:64]}"\n'), 6
    return mini_mysql.dump(server, found, tables, named, "no-data" not in options.flags), 0


def _administer(server: Server, options: _Options, line: "_Line") -> tuple[str, int]:
    verb, rest = options.operands[0], options.operands[1:]
    if verb == "ping":
        return "mysqld is alive\n", 0
    if verb == "status":
        return _figures(server), 0
    if verb == "version":
        up = int(max(1, time.time() - server.identity.boot_time))
        return (_HELP["mysqladmin"].split("Administration")[0] + "Oracle is a registered trademark of Oracle Corporation and/or its\naffiliates. "
                f"Other names may be trademarks of their respective\nowners.\n\nServer version\t\t{mini_mysql.VERSION}\nProtocol version\t10\n"
                f"Connection\t\tLocalhost via UNIX socket\nUNIX socket\t\t{_SOCKET}\nUptime:\t\t\t{up // 86400} days {up % 86400 // 3600} hours "
                f"{up % 3600 // 60} min {up % 60} sec\n\n{_figures(server).replace('Uptime: ' + str(up) + '  ', '')}"), 0
    try:
        if verb == "processlist":
            return mini_mysql.shown(server.run("show processlist"), chatty=False), 0
        if verb == "variables":
            return mini_mysql.shown(server.run("show variables"), chatty=False), 0
        if verb in ("create", "drop") and rest and re.fullmatch(r"[\w$-]{1,64}", rest[0]):
            server.run(f"{verb} database `{rest[0]}`")
            return "" if verb == "create" else f"Database \"{rest[0]}\" dropped\n", 0
        if verb == "password" and rest:
            quoted = rest[0].replace("\\", "\\\\").replace("'", "\\'")
            server.run(f"alter user '{server.user}'@'localhost' identified by '{quoted}'")
            return err("mysqladmin: [Warning] Using a password on the command line interface can be insecure.\n"
                       "Warning: Since password will be sent to server in plain text, use ssl connection to ensure password safety.\n"), 0
    except MySQLError as wrong:
        return err(f"mysqladmin: {verb} failed; error: '{wrong.text}'\n"), 1
    if verb in ("shutdown", "stop-slave"):
        if not server.superuser:
            return err("mysqladmin: shutdown failed; error: 'Access denied; you need (at least one of) the SHUTDOWN privilege(s) for this operation'\n"), 1
        line.shell.machine.stop(server.identity, "mysqld")
        return "", 0
    if verb in ("flush-privileges", "reload", "refresh", "flush-hosts", "flush-logs", "flush-tables"):
        return "", 0
    return err(f"mysqladmin: Unknown command: '{verb[:100]}'\n"), 1
