"""A small MySQL: the server the web application's ``.env`` has a password for.

The password in ``/var/www/html/.env`` and in root's shell history is there
to be used, and whoever uses it goes on to the database: ``show databases``,
``select * from users``, then a dump, or everything dropped and a ransom note
left in its place. A server that refuses its own application's password says
at once that it is not one.

The queries run in SQLite, in memory, behind an authoriser that lets nothing
through but reading and writing tables, with a limit on time, on memory and
on the length of any value. No connection outlives a command or a session;
what a visitor changed is kept as the statements they gave
(``Machine.database``) and done again for the next one.

Every person in the tables is made up. The addresses are in the decoy's own
domain, so none belongs to anybody.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import random
import re
import sqlite3
import time
import uuid
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Optional

from honeypot.core import hostfacts
from honeypot.core.watchdog import resident as _resident

VERSION = "8.0.41-0ubuntu0.20.04.1"
CLIENT = f"mysql  Ver {VERSION} for Linux on x86_64 ((Ubuntu))\n"
BANNER = """Welcome to the MySQL monitor.  Commands end with ; or \\g.
Your MySQL connection id is {id}
Server version: {version} (Ubuntu)

Copyright (c) 2000, 2025, Oracle and/or its affiliates.

Oracle is a registered trademark of Oracle Corporation and/or its
affiliates. Other names may be trademarks of their respective
owners.

Type 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.

"""
READING = ("Reading table information for completion of table and column names\n"
           "You can turn off this feature to get a quicker startup with -A\n\n")
INSECURE = "mysql: [Warning] Using a password on the command line interface can be insecure.\n"

MAX_STATEMENT = 64 * 1024
MAX_QUERY = 4 * 1024
MAX_VALUE = 32 * 1024
MAX_ROWS = 2_000
#: Bytes one visitor's databases may take, and everybody's together.
MAX_STORED = 2 * 1024 * 1024
MAX_STORED_EVERYWHERE = 32 * 1024 * 1024
_PAGE = 4096
MAX_SECONDS = 0.3
MAX_GROWTH = 32 * 1024 * 1024
MAX_DATABASES = 6
MAX_SLEEP = 60.0
#: Between two looks at the clock and at the memory, in steps of SQLite.
_STEPS = 400
#: Columns of ``information_schema`` that hold numbers.
_COUNTED = frozenset("TABLE_ROWS DATA_LENGTH ORDINAL_POSITION ID TIME VERSION AVG_ROW_LENGTH MAX_DATA_LENGTH INDEX_LENGTH DATA_FREE AUTO_INCREMENT".split())
_SYSTEM = ("information_schema", "mysql", "performance_schema", "sys")

_TOKEN = re.compile(r"""
    (?P<space>\s+|--(?=\s|$)[^\n]*|\#[^\n]*|/\*.*?\*/)
  | (?P<string>'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")
  | (?P<quoted>`(?:[^`]|``)*`)
  | (?P<open>(?:['"`]|/\*).*)                    # never closed: all of the rest, so that it is looked for once
  | (?P<number>0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w$])|\.\d+)
  | (?P<variable>@@(?:global\.|session\.)?\w+|@\w+)
  | (?P<word>[A-Za-z_$0-9][\w$]*)
  | (?P<operator><=>|<<|>>|<=|>=|<>|!=|:=|\|\||&&|.)
""", re.S | re.X)
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "Z": "\x1a"}


class MySQLError(Exception):
    def __init__(self, code: int, state: str, text: str) -> None:
        super().__init__(text)
        self.code, self.state, self.text = code, state, text

    def shown(self, line: int = 0) -> str:
        return f"ERROR {self.code} ({self.state}){f' at line {line}' if line else ''}: {self.text}\n"


@dataclass
class Reply:
    """What one statement gives."""

    columns: list[str] = field(default_factory=list)
    rows: list[tuple] = field(default_factory=list)
    #: In place of rows: ``Query OK, …``.
    said: str = ""
    wait: float = 0.0
    changed_database: bool = False


# -- the text of a statement -----------------------------------------------------

def tokens(sql: str) -> list[tuple[str, str]]:
    return [(match.lastgroup or "", match.group()) for match in _TOKEN.finditer(sql)]


def _last_value(out: list[str]) -> str:
    """Take the last value written off the end: a word, or all of a call."""
    held: list[str] = []
    level = 0
    while out:
        piece = out.pop()
        held.insert(0, piece)
        if not piece.strip():
            continue
        level += (piece == ")") - (piece == "(")
        if not level and not (piece == "(" and out and re.fullmatch(r"\w+", out[-1])):
            break
    return "".join(held)


def _plain(kind: str, text: str) -> str:
    """The value of a string or name."""
    if kind == "quoted":
        return text[1:-1].replace("``", "`")
    if kind != "string":
        return text
    quote = text[0]
    return re.sub(r"\\(.)|" + quote * 2, lambda m: quote if m[1] is None else _ESCAPES.get(m[1], ("\\" + m[1]) if m[1] in "%_" else m[1]),
                  text[1:-1], flags=re.S)


def _versioned(sql: str) -> str:
    """The statement with what is in ``/*!40101 … */`` taken out of its comment."""
    first, *rest = sql.split("/*!")
    out = [first]
    for part in rest:
        inside, closed, after = part.partition("*/")
        out.append(f" {inside.lstrip('0123456789')} {after}" if closed else "/*!" + part)
    return "".join(out).strip()


def _literal(value: str) -> str:
    return "'" + value.replace("\0", "").replace("'", "''") + "'"


def _name(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _schema(name: str) -> str:
    """A database as SQLite is told of it, which has two names of its own."""
    return _name(f"db {name}" if name.lower() in ("main", "temp") else name)


def split(text: str) -> tuple[list[tuple[str, str]], str, str]:
    """Statements, each with what ended it, and what is left unfinished.

    The third value is the prompt the client shows for the rest: ``->``, or
    the quote that is still open.
    """
    done: list[tuple[str, str]] = []
    at = start = 0
    while at < len(text):
        rest = text[at:at + 2]
        character = rest[0]
        if character in "'\"`":
            match = re.compile(r"`[^`]*`" if character == "`" else rf"{character}(?:[^{character}\\]|\\.)*{character}", re.S).match(text, at)
            if match is None:
                return done, text[start:], f"    {character}> "
            at = match.end()
        elif rest == "/*":
            end = text.find("*/", at)
            if end < 0:
                return done, text[start:], "    /*> "
            at = end + 2
        elif character == "#" or rest == "--" and (len(text) == at + 2 or text[at + 2].isspace()):
            end = text.find("\n", at)
            at = len(text) if end < 0 else end
        elif character == ";" or rest in ("\\g", "\\G"):
            width = 1 if character == ";" else 2
            done.append((text[start:at], "\\G" if rest == "\\G" else ";"))
            at = start = at + width
        elif rest == "\\c":
            at = start = at + 2
        elif character == "\\" and len(rest) == 2 and rest[1] in "!squhT":
            end = text.find("\n", at)
            end = len(text) if end < 0 else end
            done.append((text[at:end].rstrip().rstrip(";"), "\\"))
            at = start = end
        else:
            at += 1
    left = text[start:]
    return done, left if left.strip() else "", "    -> "


# -- what is in it ---------------------------------------------------------------

_FIRST = "James Maria Daniel Aisha Thomas Elena Lucas Nadia Victor Hannah Omar Claire Peter Sofia Martin Leila Adam Ingrid Paul Yara".split()
_LAST = ("Keller Haddad Novak Lindqvist Moreau Rossi Fischer Okafor Silva Petrov Andersson Murphy Costa Weber Dubois Nasser "
         "Kowalski Jensen Tanaka Ortega").split()
_FIRMS = "Northgate Bluewater Alpine Meridian Harbor Crescent Summit Redwood Lakeside Orion Pinnacle Sterling".split()
_KINDS = "Logistics Trading Medical Foods Electronics Consulting Textiles Travel Printing Marine".split()

_USER_PRIVILEGES = (
    "Select Insert Update Delete Create Drop Reload Shutdown Process File Grant References Index Alter Show_db Super Create_tmp_table "
    "Lock_tables Execute Repl_slave Repl_client Create_view Show_view Create_routine Alter_routine Create_user Event Trigger "
    "Create_tablespace").split()
_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"

#: Column: name, type, whether it may be NULL, key, default, extra.
Column = tuple[str, str, bool, str, Optional[str], str]


def _id(kind: str = "bigint unsigned") -> Column:
    return "id", kind, False, "PRI", None, "auto_increment"


def _column(name: str, kind: str, null: bool = False, key: str = "", default: Optional[str] = None) -> Column:
    return name, kind, null, key, default, ""


def application_tables(identity, database: str) -> list[str]:
    return sorted(_application(identity, database))


def error_log(identity) -> str:
    """What the server wrote when this machine started."""
    began = identity.boot_time + 38
    process = next((p.pid for p in hostfacts.processes(identity) if p.name == "mysqld"), 811)

    def line(after: float, thread: int, level: str, code: int, part: str, text: str) -> str:
        at = datetime.fromtimestamp(began + after, timezone.utc)
        return f"{at:%Y-%m-%dT%H:%M:%S.%f}Z {thread} [{level}] [MY-{code:06d}] [{part}] {text}\n"

    return (line(0.0, 0, "System", 10116, "Server", f"/usr/sbin/mysqld (mysqld {VERSION}) starting as process {process}")
            + line(0.0213, 1, "System", 13576, "InnoDB", "InnoDB initialization has started.")
            + line(1.4127, 1, "System", 13577, "InnoDB", "InnoDB initialization has ended.")
            + line(1.7804, 0, "Warning", 10068, "Server", "CA certificate ca.pem is self signed.")
            + line(1.7805, 0, "System", 13602, "Server", "Channel mysql_main configured to support TLS. Encrypted connections are now supported for this channel.")
            + line(1.8391, 0, "System", 11323, "Server", "X Plugin ready for connections. Bind-address: '127.0.0.1' port: 33060, socket: /var/run/mysqld/mysqlx.sock")
            + line(1.8392, 0, "System", 10931, "Server", f"/usr/sbin/mysqld: ready for connections. Version: '{VERSION}'  "
                   "socket: '/var/run/mysqld/mysqld.sock'  port: 3306  (Ubuntu)."))


def _application(identity, database: str) -> dict[str, tuple[list[Column], list[tuple]]]:
    """The tables of the web application, the same on every visit."""
    rng = random.Random(f"{identity.seed}:{database}:rows")
    began = identity.boot_time - 260 * 86400

    def when(after: float = 0.0) -> str:
        return f"{datetime.fromtimestamp(began + after, timezone.utc):%Y-%m-%d %H:%M:%S}"

    def bcrypt() -> str:
        return "$2y$10$" + "".join(rng.choice(_LETTERS) for _ in range(53))

    people = rng.sample([(first, last) for first in _FIRST for last in _LAST], 47)
    users, stamps = [], [_column("created_at", "timestamp", True), _column("updated_at", "timestamp", True)]
    for number, (first, last) in enumerate(people, 1):
        made = rng.uniform(0, 200 * 86400) if number > 3 else number * 600.0
        role = "admin" if number == 1 else "manager" if number in (2, 3) else "user"
        mail = f"{first[0].lower()}.{last.lower()}@{identity.domain}"
        users.append((number, f"{first} {last}", mail, bcrypt(), role, when(made + rng.uniform(0, 50 * 86400)), when(made), when(made)))
    users = [(index, *row[1:]) for index, row in enumerate(sorted(users, key=lambda row: row[6]), 1)]
    customers = []
    for number in range(1, 64):
        contact = rng.choice(people)
        firm = f"{rng.choice(_FIRMS)} {rng.choice(_KINDS)}"
        customers.append((number, firm, " ".join(contact), f"accounts{number}@{identity.domain}", f"555-01{rng.randint(0, 99):02d}",
                          when(number * 3 * 86400), when(number * 3 * 86400)))
    invoices = []
    for number in range(1, 181):
        day = number * 1.4 * 86400 + rng.uniform(0, 40000)
        invoices.append((number, f"INV-{2000 + number}", rng.randint(1, 63), f"{rng.uniform(40, 9000):.2f}",
                         rng.choice(("paid", "paid", "paid", "open", "overdue")), when(day)[:10], when(day), when(day)))
    settings = [("app.name", "Portal"), ("app.url", f"https://{identity.fqdn}"), ("mail.host", "127.0.0.1"), ("mail.from", f"noreply@{identity.domain}"),
                ("backup.path", "/var/backups"), ("maintenance", "0")]
    migrations = ["create_users_table", "create_password_resets_table", "create_failed_jobs_table", "create_customers_table",
                  "create_invoices_table", "create_settings_table", "add_role_to_users_table"]
    return {
        "customers": ([_id(), _column("name", "varchar(255)"), _column("contact", "varchar(255)", True), _column("email", "varchar(255)"),
                       _column("phone", "varchar(32)", True), *stamps], customers),
        "failed_jobs": ([_id(), _column("uuid", "varchar(255)", key="UNI"), _column("connection", "text"), _column("queue", "text"),
                         _column("payload", "longtext"), _column("exception", "longtext"),
                         _column("failed_at", "timestamp", default="CURRENT_TIMESTAMP")], []),
        "invoices": ([_id(), _column("number", "varchar(32)", key="UNI"), _column("customer_id", "bigint unsigned", key="MUL"),
                      _column("amount", "decimal(10,2)"), _column("status", "varchar(16)", default="open"), _column("issued_on", "date"), *stamps], invoices),
        "migrations": ([_id("int unsigned"), _column("migration", "varchar(255)"), _column("batch", "int")],
                       [(n, f"2021_0{3 + n // 3}_{10 + n}_00000{n}_{name}", 1 if n < 7 else 2) for n, name in enumerate(migrations, 1)]),
        "password_resets": ([_column("email", "varchar(255)", key="MUL"), _column("token", "varchar(255)"),
                             _column("created_at", "timestamp", True)],
                            [(users[row][2], bcrypt(), when(255 * 86400 + row * 3600)) for row in (4, 11)]),
        "settings": ([_id("int unsigned"), _column("key", "varchar(191)", key="UNI"), _column("value", "text", True)],
                     [(n, key, value) for n, (key, value) in enumerate(settings, 1)]),
        "users": ([_id(), _column("name", "varchar(255)"), _column("email", "varchar(255)", key="UNI"), _column("password", "varchar(255)"),
                   _column("role", "varchar(32)", default="user"), _column("last_login_at", "timestamp", True), *stamps], users),
    }


def _accounts(identity, application: str) -> tuple[list[Column], list[tuple]]:
    rng = random.Random(f"{identity.seed}:mysql.user")
    columns = [_column("Host", "char(255)", key="PRI", default=""), _column("User", "char(32)", key="PRI", default=""),
               *(_column(f"{name}_priv", "enum('N','Y')", default="N") for name in _USER_PRIVILEGES),
               _column("ssl_type", "enum('','ANY','X509','SPECIFIED')", default=""), _column("ssl_cipher", "blob"),
               *(_column(name, "int unsigned", default="0") for name in ("max_questions", "max_updates", "max_connections", "max_user_connections")),
               _column("plugin", "char(64)", default="caching_sha2_password"), _column("authentication_string", "text", True),
               _column("password_expired", "enum('N','Y')", default="N"), _column("password_last_changed", "timestamp", True),
               _column("account_locked", "enum('N','Y')", default="N")]
    changed = f"{datetime.fromtimestamp(identity.boot_time - 300 * 86400, timezone.utc):%Y-%m-%d %H:%M:%S}"

    def row(name: str, everything: bool, plugin: str = "caching_sha2_password", secret: Optional[str] = None, locked: str = "N") -> tuple:
        letters = ["Y" if everything else "N"] * len(_USER_PRIVILEGES)
        held = secret if secret is not None else digest("".join(rng.choice(_LETTERS) for _ in range(20)), rng)
        return ("localhost", name, *letters, "", "", 0, 0, 0, 0, plugin, held, "N", changed, locked)

    invalid = "$A$005$THISISACOMBINATIONOFINVALIDSALTANDPASSWORDTHATMUSTNEVERBRBEUSED"
    return columns, [row(application, False), row("debian-sys-maint", True), row("mysql.infoschema", False, secret=invalid, locked="Y"),
                     row("mysql.session", False, secret=invalid, locked="Y"), row("mysql.sys", False, secret=invalid, locked="Y"),
                     row("root", True, "auth_socket", "")]


def digest(password: str, rng: random.Random) -> str:
    """What ``authentication_string`` looks like; no password can be had from it."""
    salt = "".join(rng.choice(_LETTERS) for _ in range(20))
    body = base64.b64encode(hashlib.sha256((salt + password).encode("utf-8", "replace")).digest()).decode()[:43].replace("+", ".")
    return f"$A$005${salt}{body}"


# -- the server ------------------------------------------------------------------

class Databases:
    """What the server of one visitor's machine holds.

    Every connection to that machine works on the same one, and it is kept
    with the machine once something in it was changed.
    """

    def __init__(self, identity, secrets) -> None:
        self.schemas: dict[str, dict[str, list[Column]]] = {}
        #: Account to (password, whether it may do anything).
        self.accounts: dict[str, tuple[Optional[str], bool]] = {
            secrets.db_user: (secrets.db_password, False), "debian-sys-maint": (maintenance_password(secrets), True), "root": (None, True)}
        self.connections, self.changed = 0, False
        self.db = sqlite3.connect(":memory:", isolation_level=None, cached_statements=0)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 256 * 1024)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 200)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 30)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 200)
        self.db.execute("PRAGMA temp_store=MEMORY")
        #: The connection whose statement is running, for what depends on it.
        self.asking = SimpleNamespace(server=None)
        self.named = _functions(self.db, self.asking)
        for name in ("mysql", "performance_schema", "sys", secrets.db_name):
            self.attach(name)
        for table, (columns, rows) in _application(identity, secrets.db_name).items():
            self.make(secrets.db_name, table, columns, rows)
        columns, rows = _accounts(identity, secrets.db_user)
        self.make("mysql", "user", columns, rows)
        self.make("mysql", "db", [_column("Host", "char(255)", key="PRI"), _column("Db", "char(64)", key="PRI"), _column("User", "char(32)", key="PRI"),
                                   _column("Select_priv", "enum('N','Y')"), _column("Insert_priv", "enum('N','Y')")],
                   [("localhost", secrets.db_name, secrets.db_user, "Y", "Y"), ("localhost", "sys", "mysql.sys", "N", "N")])
        self.make("mysql", "func", [_column("name", "char(64)", key="PRI"), _column("ret", "tinyint"), _column("dl", "char(128)"),
                                     _column("type", "enum('function','aggregate')")], [])
        self.make("mysql", "plugin", [_column("name", "varchar(64)", key="PRI"), _column("dl", "varchar(128)")], [])
        self.make("sys", "sys_config", [_column("variable", "varchar(128)", key="PRI"), _column("value", "varchar(128)", True)],
                   [("diagnostics.allow_i_s_tables", "OFF"), ("statement_truncate_len", "64")])
        self.make("performance_schema", "threads", [_column("THREAD_ID", "bigint unsigned", key="PRI"), _column("NAME", "varchar(128)")],
                   [(1, "thread/sql/main"), (3, "thread/innodb/io_ibuf_thread"), (43, "thread/sql/event_scheduler")])
        self.size = 0
        self.measure()
        _open.add(self)

    def __del__(self) -> None:
        with contextlib.suppress(sqlite3.Error, AttributeError):
            self.db.close()

    def __deepcopy__(self, _memo: dict) -> "Databases":
        """The machine is copied for its visitor's next session; these stay its own."""
        return self

    def attach(self, name: str) -> None:
        self.db.execute(f"ATTACH ':memory:' AS {_schema(name)}")
        self.schemas[name] = {}

    def _pages(self, name: str) -> int:
        return self.db.execute(f"PRAGMA {_schema(name)}.page_count").fetchone()[0]

    def measure(self) -> None:
        self.size = _PAGE * sum(map(self._pages, self.schemas))

    def make_room(self) -> None:
        """Let a database grow by what there is left for all of them."""
        left = max(0, min(MAX_STORED - self.size, MAX_STORED_EVERYWHERE - sum(store.size for store in _open))) // _PAGE
        for name in self.schemas:
            self.db.execute(f"PRAGMA {_schema(name)}.max_page_count = {self._pages(name) + left}")

    def discard(self, database: str, table: str) -> None:
        self.db.execute(f"DROP TABLE {_schema(database)}.{_name(table)}")
        del self.schemas[database][table]

    def make(self, database: str, table: str, columns: list[Column], rows: list[tuple]) -> None:
        shapes = []
        for name, kind, null, _key, default, extra in columns:
            numeric = re.match(r"(?i)(tiny|small|medium|big)?int|bit|year", kind)
            shape = "INTEGER" if numeric else "REAL" if re.match(r"(?i)float|double", kind) else "TEXT"
            if extra:
                shapes.append(f"{_name(name)} INTEGER PRIMARY KEY")
                continue
            known = {"current_timestamp": "CURRENT_TIMESTAMP", "null": "NULL"}.get((default or "").lower())
            shapes.append(f"{_name(name)} {shape}{' COLLATE NOCASE' if shape == 'TEXT' else ''}{'' if null else ' NOT NULL'}"
                          + (f" DEFAULT {known or _literal(default)}" if default is not None else "" if null else f" DEFAULT {_literal('') if shape == 'TEXT' else 0}"))
        self.db.execute(f"CREATE TABLE {_schema(database)}.{_name(table)} ({', '.join(shapes)})")
        self.schemas[database][table] = columns
        try:
            if rows:
                self.db.executemany(f"INSERT INTO {_schema(database)}.{_name(table)} VALUES ({', '.join('?' * len(columns))})", rows)
        except sqlite3.Error:
            self.discard(database, table)
            raise


#: Those there are, to know what they take together.
_open: "weakref.WeakSet[Databases]" = weakref.WeakSet()


class Server:
    """One connection to the databases of a visitor's machine."""

    def __init__(self, identity, secrets, held: Optional[Databases] = None) -> None:
        self.identity, self.secrets = identity, secrets
        self.store = held if held is not None else Databases(identity, secrets)
        self.store.connections += 1
        self.db, self.schemas, self.accounts = self.store.db, self.store.schemas, self.store.accounts
        self.user, self.database, self.superuser = "", "", False
        self.now, self.slept, self.last_id, self.affected = time.time(), 0.0, 0, 0
        self.rng = random.Random()

    def close(self) -> None:
        self.store.connections -= 1
        self._forget_catalogue()

    # -- who may in ----------------------------------------------------------

    def login(self, user: str, password: str, system_user: str, over_socket: bool, host: str = "localhost") -> None:
        """Raises for an account or password that is not let in."""
        held = self.accounts.get(user)
        if user == "root" and held is not None and held[0] is None:
            if system_user != "root" or not over_socket:
                raise MySQLError(1698, "28000", f"Access denied for user 'root'@'{host}'")
        elif held is None or held[0] != password:
            raise MySQLError(1045, "28000", f"Access denied for user '{user[:32]}'@'{host}' (using password: {'YES' if password else 'NO'})")
        self.user, self.superuser = user, held[1]

    def databases(self) -> list[str]:
        names = {"information_schema", *self.schemas}
        return sorted(names if self.superuser else names - {"mysql", "sys", *self._foreign()})

    def _foreign(self) -> set[str]:
        return {name for name in self.schemas if name != self.secrets.db_name}

    def use(self, name: str) -> None:
        found = next((held for held in ("information_schema", *self.schemas) if held.lower() == name.lower()), None)
        if found is not None and found in self.databases():
            self.database = found
            return
        if not self.superuser:
            raise MySQLError(1044, "42000", f"Access denied for user '{self.user}'@'localhost' to database '{name[:64]}'")
        raise MySQLError(1049, "42000", f"Unknown database '{name[:64]}'")

    # -- building it ---------------------------------------------------------

    # -- running a statement -------------------------------------------------

    def run(self, sql: str) -> Reply:
        self.now, self.slept = time.time(), 0.0
        self.rng.seed(self.now)
        return self._run(sql.strip())

    def _run(self, sql: str) -> Reply:
        if len(sql) > MAX_STATEMENT:
            raise MySQLError(1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes")
        # What a dump hides from other databases, MySQL runs.
        sql = _versioned(sql)
        parts = [(kind, text) for kind, text in tokens(sql) if kind != "space"]
        if not parts:
            raise MySQLError(1065, "42000", "Query was empty")
        words = [text.lower() if kind == "word" else "" for kind, text in parts]
        verb = words[0]
        if verb in ("select", "with") or parts[0][1] == "(":
            return self._select(sql, parts, words)
        if verb == "show":
            return self._show(parts, words)
        if verb in ("desc", "describe", "explain") and len(parts) > 1:
            if words[1] in ("select", "insert", "update", "delete"):
                return Reply(["id", "select_type", "table", "type", "rows", "Extra"], [(1, "SIMPLE", None, "ALL", 47, None)])
            return self._columns(*self._table_at(parts, 1)[:2])
        if verb == "use" and len(parts) > 1:
            self.use(_plain(*parts[1]))
            return Reply(said="Database changed\n", changed_database=True)
        if verb in ("insert", "replace", "update", "delete", "truncate", "create", "drop", "alter", "rename", "grant", "revoke"):
            self.store.make_room()
            try:
                return self._change(sql, parts, words)
            except sqlite3.Error as problem:
                raise self._as_mysql(sql, str(problem)) from None
            finally:
                self.store.changed = True
                self.store.measure()
        if verb in ("set", "flush", "commit", "rollback", "begin", "start", "lock", "unlock", "analyze", "optimize", "savepoint"):
            if verb == "flush" and not self.superuser:
                raise MySQLError(1227, "42000", "Access denied; you need (at least one of) the RELOAD privilege(s) for this operation")
            return Reply(said="Query OK, 0 rows affected (0.00 sec)\n")
        if verb in ("load", "handler", "call", "do", "kill", "shutdown", "install"):
            raise {"load": MySQLError(1290, "HY000", _SECURE), "install": MySQLError(1126, "HY000", _library(_plain(*parts[-1]))),
                   "kill": MySQLError(1094, "HY000", f"Unknown thread id: {parts[-1][1][:20]}"),
                   "call": MySQLError(1305, "42000", f"PROCEDURE {_plain(*parts[-1])[:64]} does not exist")}.get(verb, self._syntax(sql, 0))
        raise self._syntax(sql, 0)

    @staticmethod
    def _syntax(sql: str, at: int) -> MySQLError:
        near, line = sql[at:at + 80], sql.count("\n", 0, at) + 1
        return MySQLError(1064, "42000", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for "
                                         f"the right syntax to use near '{near}' at line {line}")

    # -- reading -------------------------------------------------------------

    def _select(self, sql: str, parts, words) -> Reply:
        if len(sql) > MAX_QUERY:
            raise MySQLError(1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes")
        if "outfile" in words or "dumpfile" in words:
            if not self.superuser:
                raise MySQLError(1227, "42000", "Access denied; you need (at least one of) the FILE privilege(s) for this operation")
            raise MySQLError(1290, "HY000", _SECURE)
        if "information_schema" in words or self.database == "information_schema" or "information_schema" in (_plain(*p).lower() for p in parts):
            self._catalogue()
        columns, rows = self._guard(sql, self._translated(sql), read_only=True)
        names = _headers(sql, columns) if parts[0][1] != "(" and words[0] == "select" else columns
        return Reply(names, rows, wait=min(self.slept, MAX_SLEEP))

    def _figures(self, database: str, table: str) -> tuple:
        """What ``SHOW TABLE STATUS`` says of a table after its name."""
        shape = self.schemas[database][table]
        rows = self.db.execute(f"SELECT count(*) FROM {_schema(database)}.{_name(table)}").fetchone()[0]
        size = 16384 * (1 + rows // 90)
        made = datetime.fromtimestamp(self.identity.boot_time - 86400 * (90 + len(database) * 7) + len(table), timezone.utc)
        return ("InnoDB", 10, "Dynamic", rows, size // rows if rows else 0, size, 0, 16384 * sum(column[3] in ("MUL", "UNI") for column in shape), 0,
                rows + 1 if any("auto_increment" in (column[5] or "") for column in shape) else None, f"{made:%Y-%m-%d %H:%M:%S}", None, None,
                "utf8_bin" if database == "mysql" else "utf8mb4_unicode_ci", None, "", "")

    def _catalogue(self) -> None:
        """``information_schema``, made when somebody asks for it."""
        self._forget_catalogue()
        seen = [name for name in self.databases() if name in self.schemas]
        tables, columns = [], []
        for database in seen:
            for table, shape in self.schemas[database].items():
                tables.append(("def", database, table, "BASE TABLE", *self._figures(database, table)))
                columns += [("def", database, table, c[0], n, c[4], "YES" if c[2] else "NO", re.split(r"[ (]", c[1])[0], c[1], c[3], c[5])
                            for n, c in enumerate(shape, 1)]
        del columns[MAX_ROWS:]
        self.store.attach("information_schema")

        def make(name: str, shape: str, rows: list[tuple]) -> None:
            self.store.make("information_schema", name, [_column(c, "bigint unsigned" if c in _COUNTED
                                                           else "varchar(64)", True) for c in shape.split()], rows)

        make("SCHEMATA", "CATALOG_NAME SCHEMA_NAME DEFAULT_CHARACTER_SET_NAME DEFAULT_COLLATION_NAME",
             [("def", name, "utf8mb4", "utf8mb4_0900_ai_ci") for name in self.databases()])
        make("TABLES", "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME TABLE_TYPE ENGINE VERSION ROW_FORMAT TABLE_ROWS AVG_ROW_LENGTH DATA_LENGTH "
                       "MAX_DATA_LENGTH INDEX_LENGTH DATA_FREE AUTO_INCREMENT CREATE_TIME UPDATE_TIME CHECK_TIME TABLE_COLLATION CHECKSUM "
                       "CREATE_OPTIONS TABLE_COMMENT", tables)
        make("COLUMNS", "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME COLUMN_NAME ORDINAL_POSITION COLUMN_DEFAULT IS_NULLABLE DATA_TYPE COLUMN_TYPE "
                        "COLUMN_KEY EXTRA", columns)
        make("USER_PRIVILEGES", "GRANTEE TABLE_CATALOG PRIVILEGE_TYPE IS_GRANTABLE",
             [(f"'{self.user}'@'localhost'", "def", p, "YES" if self.superuser else "NO")
              for p in (["SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "FILE", "SUPER"] if self.superuser else ["USAGE"])])
        make("PROCESSLIST", "ID USER HOST DB COMMAND TIME STATE INFO", self._sessions())
        make("PLUGINS", "PLUGIN_NAME PLUGIN_STATUS PLUGIN_TYPE PLUGIN_LIBRARY", [("auth_socket", "ACTIVE", "AUTHENTICATION", "auth_socket.so")])

    def _forget_catalogue(self) -> None:
        if self.schemas.pop("information_schema", None) is not None:
            self.db.execute("DETACH information_schema")

    def _sessions(self) -> list[tuple]:
        rows = [(5, "event_scheduler", "localhost", None, "Daemon", int(max(1, self.now - self.identity.boot_time)), "Waiting on empty queue", None)]
        return (rows if self.superuser else []) + [(self.connection, self.user, "localhost", self.database or None, "Query", 0, "init", "show processlist")]

    @property
    def connection(self) -> int:
        return 8 + int(max(0, self.now - self.identity.boot_time) // 900)

    def _guard(self, sql: str, translated: str, read_only: bool) -> tuple[list[str], list[tuple]]:
        """Run it in SQLite, inside the limits."""
        until, memory = time.monotonic() + MAX_SECONDS, _resident()
        ran_out: list[bool] = []

        def look() -> int:
            if time.monotonic() > until or _resident() - memory > MAX_GROWTH:
                ran_out.append(True)
                return 1
            return 0

        allowed = _READING if read_only else _READING | _WRITING
        self.store.asking.server = self
        self.db.set_progress_handler(look, _STEPS)
        self.db.set_authorizer(lambda action, first, second, _db, _by: sqlite3.SQLITE_OK if action in allowed and (
            action != sqlite3.SQLITE_FUNCTION or second in _BUILT_IN or str(second).startswith("my_")) else sqlite3.SQLITE_DENY)
        try:
            cursor = self.db.execute(translated)
            rows = cursor.fetchmany(MAX_ROWS)
            columns = [column[0] for column in cursor.description or ()]
            self.last_id, self.affected = cursor.lastrowid or self.last_id, max(cursor.rowcount, 0)
            cursor.close()
            return columns, rows
        except (sqlite3.Error, sqlite3.Warning, OverflowError, UnicodeEncodeError) as problem:
            if ran_out:
                raise MySQLError(1317, "70100", "Query execution was interrupted") from None
            raise self._as_mysql(sql, str(problem)) from None
        finally:
            self.store.asking.server = None
            self.db.set_authorizer(None)
            self.db.set_progress_handler(None, 0)

    def _as_mysql(self, sql: str, problem: str) -> MySQLError:
        """SQLite's complaint in MySQL's words."""
        problem = re.sub(r"\bdb (?=(?:main|temp)\.)", "", problem)
        if "is full" in problem:
            target = re.search(r"(?i)\b(?:into|update|table|from)\s+(?:if\s+not\s+exists\s+)?(?:ignore\s+)?[`\w$.]*?([\w$]+)`?(?![\w$`.])", sql)
            return MySQLError(1114, "HY000", f"The table '{target[1][:64] if target else 'user'}' is full")
        if "same number of result columns" in problem:
            return MySQLError(1222, "21000", "The used SELECT statements have a different number of columns")
        found = re.match(r"no such table: (?:([^.]+)\.)?(.+)", problem)
        if found:
            return MySQLError(1146, "42S02", f"Table '{found[1] or self.database}.{found[2]}' doesn't exist")
        found = re.match(r"no such column: (.+)", problem) or re.search(r"has no column named (.+)", problem)
        if found:
            name = found[1].split(" - ")[0].strip('"')
            clause = "where clause" if re.search(rf"(?is)\bwhere\b.*{re.escape(name.split('.')[-1])}", sql) else (
                "order clause" if re.search(rf"(?is)\border\s+by\b.*{re.escape(name.split('.')[-1])}", sql) else "field list")
            return MySQLError(1054, "42S22", f"Unknown column '{name}' in '{clause}'")
        found = re.match(r"ambiguous column name: (.+)", problem)
        if found:
            return MySQLError(1052, "23000", f"Column '{found[1]}' in field list is ambiguous")
        found = re.match(r"(?:UNIQUE|PRIMARY KEY).* failed: (?:.*\.)?(\w+)", problem)
        if found:
            return MySQLError(1062, "23000", f"Duplicate entry for key '{found[1]}'")
        if "columns but" in problem or "values for" in problem:
            return MySQLError(1136, "21S01", "Column count doesn't match value count at row 1")
        found = re.match(r'near "(.*)": syntax error', problem, re.S)
        at = max(0, sql.lower().rfind(found[1].lower())) if found and found[1] else len(sql)
        return self._syntax(sql, at)

    def _translated(self, sql: str) -> str:
        """A MySQL statement as SQLite would have it."""
        out: list[str] = []
        parts = tokens(sql)
        wants_table, depth, lists = False, 0, set()
        #: What ``WITH name AS (…)`` makes: tables of no database.
        made = {name.lower() for name in re.findall(r"(?i)\b(\w+)\s*(?:\([\w\s,]*\)\s*)?\bas\s*\(", sql[:MAX_QUERY])} if re.match(r"(?i)\s*with\b", sql) else set()
        index = 0

        def following(at: int) -> int:
            at += 1
            while at < len(parts) and parts[at][0] == "space":
                at += 1
            return at

        while index < len(parts):
            kind, text = parts[index]
            lowered = text.lower() if kind == "word" else ""
            after = following(index)
            beside = parts[after][1] if after < len(parts) else ""
            if kind == "space":
                out.append(" ")
            elif kind == "string":
                value = _plain(kind, text)
                while after < len(parts) and parts[after][0] == "string" and len(value) < MAX_VALUE:
                    value += _plain(*parts[after])
                    index, after = after, following(after)
                out.append(_literal(value[:MAX_VALUE]))
            elif kind == "number" and lowered == "" and text[:2].lower() == "0x":
                out.append(_literal(bytes.fromhex(text[2:].zfill(len(text[2:]) + len(text[2:]) % 2)).decode("latin-1")))
            elif kind == "variable":
                out.append(_literal(str(self.variables().get(text.lstrip("@").split(".")[-1].lower(), ""))) if text.startswith("@@") else "NULL")
            elif wants_table and (kind == "quoted" or kind == "word" and lowered not in _NOT_TABLES):
                name = _plain(kind, text)
                wants_table = False
                if name.lower().startswith(("sqlite_", "pragma_", "dbstat")):
                    raise MySQLError(1146, "42S02", f"Table '{self.database}.{name[:64]}' doesn't exist")
                if name.lower() in made:
                    out.append(_name(name))
                elif beside == "." and following(after) < len(parts):
                    index = following(after)
                    if _plain(*parts[index]).lower().startswith("sqlite_"):
                        raise MySQLError(1146, "42S02", f"Table '{name[:64]}.{_plain(*parts[index])[:64]}' doesn't exist")
                    out.append(f"{_schema(self._known(name))}.{_name(_plain(*parts[index]))}")
                elif lowered == "dual" and kind == "word":
                    out.append("(SELECT 1)")
                else:
                    if not self.database:
                        raise MySQLError(1046, "3D000", "No database selected")
                    out.append(f"{_schema(self.database)}.{_name(name)}")
            elif kind == "quoted":
                out.append(_name(_plain(kind, text)))
            elif kind == "word":
                if beside == "(" and lowered not in _NOT_FUNCTIONS and lowered not in made:
                    if lowered not in _BUILT_IN and f"my_{lowered}" not in self.store.named:
                        raise MySQLError(1305, "42000", f"FUNCTION {self.database + '.' if self.database else ''}{text[:64]} does not exist")
                    out.append(f"my_{lowered}" if f"my_{lowered}" in self.store.named else text)
                elif lowered == "separator":
                    index = after
                    out.append(", " + _literal("\x01" + _plain(*parts[after]) if after < len(parts) else ""))
                elif lowered in ("binary", "distinctrow", "sql_no_cache", "low_priority", "ignore", "delayed"):
                    pass
                elif lowered in ("current_user", "current_date") and beside != "(":
                    out.append(f"my_{lowered}()")
                elif lowered in ("regexp", "rlike"):
                    out.append("LIKE")
                else:
                    out.append(text)
                if lowered in ("from", "join", "into", "update", "table"):
                    wants_table = True
                    if lowered == "from":
                        lists.add(depth)
                elif lowered in ("where", "group", "order", "limit", "having", "set", "values", "on", "union"):
                    lists.discard(depth)
                    wants_table = False
            elif text == "^" and out and after < len(parts):
                # SQLite has no such operator, so it becomes a call: around
                # what was written last and what is written next.
                left, right = _last_value(out), after
                if parts[right][1] in "-~" and following(right) < len(parts):
                    right = following(right)
                if parts[right][0] == "word" and following(right) < len(parts) and parts[following(right)][1] == "(":
                    right = following(right)
                if parts[right][1] == "(":
                    level = 0
                    for right in range(right, len(parts)):
                        level += (parts[right][1] == "(") - (parts[right][1] == ")")
                        if not level:
                            break
                out.append(f"my_xor({left}, {self._translated(''.join(text for _kind, text in parts[after:right + 1]))})")
                index = right
            else:
                if text == "(":
                    depth += 1
                    wants_table = False
                elif text == ")":
                    lists.discard(depth)
                    depth -= 1
                elif text == "," and depth in lists:
                    wants_table = True
                out.append({"||": " OR ", "&&": " AND ", "<=>": " IS ", ";": " ", "/": " * 1.0 / "}.get(text, text))
            index += 1
        return "".join(out)

    def _known(self, name: str) -> str:
        found = next((held for held in self.schemas if held.lower() == name.lower()), name)
        if found not in self.databases():
            if self.superuser:
                raise MySQLError(1049, "42000", f"Unknown database '{name[:64]}'")
            raise MySQLError(1142, "42000", f"SELECT command denied to user '{self.user}'@'localhost' for table '{name[:64]}'")
        return found

    # -- SHOW and DESCRIBE ---------------------------------------------------

    def _table_at(self, parts, at: int) -> tuple[str, str, int]:
        """The table named at ``at``: its database, its name and what follows."""
        while at < len(parts) and parts[at][1].lower() in ("if", "exists", "not", "ignore"):
            at += 1
        if at >= len(parts):
            raise self._syntax("", 0)
        first = _plain(*parts[at])
        if at + 2 < len(parts) and parts[at + 1][1] == ".":
            return self._known(first), _plain(*parts[at + 2]), at + 3
        if not self.database:
            raise MySQLError(1046, "3D000", "No database selected")
        return self.database, first, at + 1

    def _held(self, database: str, table: str) -> str:
        """The table's name as it was made, or the complaint that there is none."""
        found = next((name for name in self.schemas.get(database, {}) if name.lower() == table.lower()), None)
        if found is None:
            raise MySQLError(1146, "42S02", f"Table '{database}.{table[:64]}' doesn't exist")
        return found

    def _columns(self, database: str, table: str, full: bool = False) -> Reply:
        if database == "information_schema":
            self._catalogue()
        shape = self.schemas[database][self._held(database, table)]
        rows = [(name, kind, "YES" if null else "NO", key, default, extra or ("DEFAULT_GENERATED" if default == "CURRENT_TIMESTAMP" else ""))
                for name, kind, null, key, default, extra in shape]
        if not full:
            return Reply(["Field", "Type", "Null", "Key", "Default", "Extra"], rows)
        sorting = "utf8_bin" if database == "mysql" else "utf8mb4_unicode_ci"
        return Reply(["Field", "Type", "Collation", "Null", "Key", "Default", "Extra", "Privileges", "Comment"], [
            (row[0], row[1], sorting if re.match(r"(var)?char|\w*text|enum|set", row[1]) else None, *row[2:], "select,insert,update,references", "")
            for row in rows])

    def _show(self, parts, words) -> Reply:
        if len(parts) < 2:
            raise self._syntax("", 0)
        asked = [word for word in words[1:] if word not in ("full", "global", "session", "extended")]
        what = asked[0] if asked else ""
        pattern = _plain(*parts[words.index("like") + 1]) if "like" in words and words.index("like") + 1 < len(parts) else None
        matches: Callable[[str], bool] = lambda text: pattern is None or _like(text.lower(), pattern.lower())
        suffix = f" ({pattern})" if pattern is not None else ""
        place = next((i for i, word in enumerate(words) if word in ("from", "in")), None)
        if what in ("databases", "schemas"):
            return Reply([f"Database{suffix}"], [(name,) for name in self.databases() if matches(name)])
        if what in ("tables", "table") and "status" not in words:
            database = self._known_or_information(_plain(*parts[place + 1])) if place is not None and place + 1 < len(parts) else self.database
            if not database:
                raise MySQLError(1046, "3D000", "No database selected")
            if database == "information_schema":
                self._catalogue()
            names = [name for name in sorted(self.schemas[database]) if matches(name)]
            if "full" in words:
                return Reply([f"Tables_in_{database}{suffix}", "Table_type"], [(name, "BASE TABLE") for name in names])
            return Reply([f"Tables_in_{database}{suffix}"], [(name,) for name in names])
        if what == "table":
            database = self._known_or_information(_plain(*parts[place + 1])) if place is not None and place + 1 < len(parts) else self.database
            if not database:
                raise MySQLError(1046, "3D000", "No database selected")
            return Reply(["Name", "Engine", "Version", "Row_format", "Rows", "Avg_row_length", "Data_length", "Max_data_length", "Index_length", "Data_free",
                          "Auto_increment", "Create_time", "Update_time", "Check_time", "Collation", "Checksum", "Create_options", "Comment"],
                         [(name, *self._figures(database, name)) for name in sorted(self.schemas.get(database, {})) if matches(name)])
        if what in ("columns", "fields", "index", "indexes", "keys") and place is not None:
            database, table, _after = self._table_at(parts, place + 1)
            if what in ("columns", "fields"):
                return self._columns(database, table, "full" in words)
            table = self._held(database, table)
            return Reply(["Table", "Non_unique", "Key_name", "Seq_in_index", "Column_name", "Index_type"], [
                (table, int(c[3] == "MUL"), "PRIMARY" if c[3] == "PRI" else f"{table}_{c[0]}_unique" if c[3] == "UNI" else f"{table}_{c[0]}_index", 1, c[0], "BTREE")
                for c in self.schemas[database][table] if c[3]])
        if what == "create" and len(parts) > 3:
            if words[2] in ("database", "schema"):
                name = self._known(_plain(*parts[3]))
                return Reply(["Database", "Create Database"], [(name, f"CREATE DATABASE `{name}` /*!40100 DEFAULT CHARACTER SET utf8mb4 "
                                                                      "COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */")])
            database, table, _after = self._table_at(parts, 3)
            table = self._held(database, table)
            return Reply(["Table", "Create Table"], [(table, self.create_table(database, table))])
        if what == "grants":
            if self.superuser:
                return Reply([f"Grants for {self.user}@localhost"], [(f"GRANT ALL PRIVILEGES ON *.* TO `{self.user}`@`localhost` WITH GRANT OPTION",),
                                                                      ("GRANT PROXY ON ''@'' TO 'root'@'localhost' WITH GRANT OPTION",)])
            return Reply([f"Grants for {self.user}@localhost"], [(f"GRANT USAGE ON *.* TO `{self.user}`@`localhost`",),
                                                                  (f"GRANT ALL PRIVILEGES ON `{self.secrets.db_name}`.* TO `{self.user}`@`localhost`",)])
        if what == "variables":
            wanted = _plain(*parts[-1]) if "where" in words else None
            return Reply(["Variable_name", "Value"], [(name, str(value)) for name, value in sorted(self.variables().items())
                                                      if (name == wanted if wanted is not None else matches(name))])
        if what == "status":
            up = int(max(1, self.now - self.identity.boot_time))
            return Reply(["Variable_name", "Value"], [row for row in (
                ("Aborted_connects", "3"), ("Connections", str(self.connection)), ("Queries", str(up // 7)), ("Threads_connected", "1"),
                ("Threads_running", "2"), ("Uptime", str(up))) if matches(row[0])])
        if what == "processlist":
            return Reply(["Id", "User", "Host", "db", "Command", "Time", "State", "Info"], self._sessions())
        if what == "plugins":
            return Reply(["Name", "Status", "Type", "Library", "License"], [
                ("mysql_native_password", "ACTIVE", "AUTHENTICATION", None, "GPL"), ("caching_sha2_password", "ACTIVE", "AUTHENTICATION", None, "GPL"),
                ("InnoDB", "ACTIVE", "STORAGE ENGINE", None, "GPL"), ("auth_socket", "ACTIVE", "AUTHENTICATION", "auth_socket.so", "GPL")])
        if what == "engines":
            return Reply(["Engine", "Support", "Comment"], [("InnoDB", "DEFAULT", "Supports transactions, row-level locking, and foreign keys"),
                                                            ("MyISAM", "YES", "MyISAM storage engine"), ("CSV", "YES", "CSV storage engine")])
        if what in ("warnings", "errors", "triggers", "events", "function", "procedure", "slave", "master", "open", "binary"):
            return Reply()
        raise self._syntax(" ".join(text for _kind, text in parts), len(parts[0][1]) + 1)

    def _known_or_information(self, name: str) -> str:
        return "information_schema" if name.lower() == "information_schema" else self._known(name)

    def _count(self, database: str, table: str) -> int:
        return self.db.execute(f"SELECT count(*) FROM {_schema(database)}.{_name(table)}").fetchone()[0]

    def create_table(self, database: str, table: str) -> str:
        shape = self.schemas[database][table]
        lines = []
        for name, kind, null, _key, default, extra in shape:
            collation = " COLLATE utf8mb4_unicode_ci" if re.match(r"varchar|char|text|longtext", kind) else ""
            shown = "" if default is None and not null else " DEFAULT NULL" if default is None else (
                f" DEFAULT {default}" if default == "CURRENT_TIMESTAMP" else f" DEFAULT '{default}'")
            nullable = " NULL" if kind == "timestamp" and null else "" if null else " NOT NULL"
            lines.append(f"  `{name}` {kind}{collation}{nullable}{shown if not extra else ' AUTO_INCREMENT'}")
        keys = [c[0] for c in shape if c[3] == "PRI"]
        lines += ["  PRIMARY KEY (" + ",".join(f"`{key}`" for key in keys) + ")"] if keys else []
        lines += [f"  UNIQUE KEY `{table}_{c[0]}_unique` (`{c[0]}`)" for c in shape if c[3] == "UNI"]
        lines += [f"  KEY `{table}_{c[0]}_index` (`{c[0]}`)" for c in shape if c[3] == "MUL"]
        count = f" AUTO_INCREMENT={self._count(database, table) + 1}" if any(c[5] for c in shape) else ""
        return f"CREATE TABLE `{table}` (\n" + ",\n".join(lines) + f"\n) ENGINE=InnoDB{count} DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"

    def rows_of(self, database: str, table: str) -> list[tuple]:
        return self.db.execute(f"SELECT * FROM {_schema(database)}.{_name(self._held(database, table))}").fetchmany(MAX_ROWS)

    # -- changing it ---------------------------------------------------------

    def _change(self, sql: str, parts, words) -> Reply:
        verb, what = words[0], words[1] if len(words) > 1 else ""
        if verb in ("grant", "revoke") or what == "user" or verb == "set":
            return self._account(sql, parts, words)
        if verb == "create" and what in ("function", "aggregate"):
            if "soname" in words:
                raise MySQLError(1126, "HY000", _library(_plain(*parts[-1])))
            raise MySQLError(1418, "HY000", "This function has none of DETERMINISTIC, NO SQL, or READS SQL DATA in its declaration and binary "
                                            "logging is enabled (you *might* want to use the less safe log_bin_trust_function_creators variable)")
        if what in ("database", "schema"):
            return self._change_database(parts, words)
        if verb == "create" and what in ("table", "temporary"):
            return self._create_table(sql, parts, words)
        if what in ("index", "unique", "view", "trigger", "procedure", "event", "fulltext"):
            return Reply(said="Query OK, 0 rows affected (0.02 sec)\nRecords: 0  Duplicates: 0  Warnings: 0\n")
        if verb == "drop" and what == "table":
            return self._drop_tables(parts, words)
        if verb in ("alter", "rename", "truncate"):
            at = 2 if what == "table" else 1
            while True:
                database, table, at = self._table_at(parts, at)
                self._writable(database, verb, table)
                table = self._held(database, table)
                if verb == "alter":
                    return self._alter(sql, database, table, parts[at:])
                if verb == "truncate":
                    self.db.execute(f"DELETE FROM {_schema(database)}.{_name(table)}")
                    break
                if at >= len(parts) or words[at] != "to":
                    raise self._syntax(sql, len(sql))
                to, target, at = self._table_at(parts, at + 1)
                self._writable(to, verb, target)
                self._move(sql, database, table, to, target[:64], self.schemas[database][table], {})
                if at >= len(parts) or parts[at][1] != ",":
                    break
                at += 1
            return Reply(said="Query OK, 0 rows affected (0.03 sec)\n")
        at = next((i + 1 for i, word in enumerate(words) if word in ("into", "from")), 1)
        database, table, _after = self._table_at(parts, at)
        self._writable(database, verb, table)
        self._held(database, table)
        translated = self._translated(sql)
        if verb in ("update", "delete"):
            # SQLite is built without LIMIT for these.
            translated = re.sub(r"(?is)\s+(order\s+by\s+[\w\"., ]+\s+)?limit\s+\d+\s*$", "", translated)
        self._guard(sql, translated, read_only=False)
        count = self.affected
        said = f"Query OK, {count} row{'s' if count != 1 else ''} affected (0.0{1 if count else 0} sec)\n"
        if verb == "update":
            said += f"Rows matched: {count}  Changed: {count}  Warnings: 0\n"
        elif verb == "insert" and count > 1:
            said += f"Records: {count}  Duplicates: 0  Warnings: 0\n"
        return Reply(said=said + ("" if said.count("\n") > 1 else ""))

    def _alter(self, sql: str, database: str, table: str, parts) -> Reply:
        """ALTER TABLE. Clauses about keys, engines and the like are taken as done."""
        shape, target, to = list(self.schemas[database][table]), table, database
        #: Column to what it was called before; new ones are not in it.
        before = {column[0]: column[0] for column in shape}

        def place(name: str) -> int:
            at = next((i for i, column in enumerate(shape) if column[0].lower() == name.lower()), None)
            if at is None:
                raise MySQLError(1054, "42S22", f"Unknown column '{name[:64]}' in '{table}'")
            return at

        def put(at: int, item) -> None:
            """A definition, and where it says to go."""
            column = self._column_of(sql, item)
            if any(held[0].lower() == column[0].lower() for held in shape):
                raise MySQLError(1060, "42S21", f"Duplicate column name '{column[0]}'")
            last = [text.lower() for _kind, text in item[-2:]]
            at = 0 if last[-1:] == ["first"] else place(_plain(*item[-1])) + 1 if last[:1] == ["after"] and len(item) > 2 else at
            shape.insert(at, column)

        for item in _items(parts):
            verb, rest = item[0][1].lower(), item[1:]
            if verb == "rename" and rest and rest[0][1].lower() == "column" and len(rest) == 4:
                at, name = place(_plain(*rest[1])), _plain(*rest[3])[:64]
                before[name] = before.pop(shape[at][0], name)
                shape[at] = (name, *shape[at][1:])
            elif verb == "rename" and rest and rest[0][1].lower() not in ("index", "key"):
                to, target, _after = self._table_at(rest, 1 if rest[0][1].lower() in ("to", "as") else 0)
                self._writable(to, "alter", target)
            elif verb in ("add", "drop", "modify", "change") and rest:
                if rest[0][1].lower() == "column" and rest[0][0] == "word":
                    rest = rest[1:]
                elif rest[0][0] == "word" and rest[0][1].lower() in _KEY_WORDS:
                    continue
                if not rest:
                    raise self._syntax(sql, len(sql))
                name = _plain(*rest[0])
                if verb == "add":
                    for one in _items(rest[1:]) if rest[0][1] == "(" else [rest]:
                        put(len(shape), one)
                elif verb == "drop":
                    if not any(column[0].lower() == name.lower() for column in shape):
                        raise MySQLError(1091, "42000", f"Can't DROP '{name[:64]}'; check that column/key exists")
                    before.pop(shape.pop(place(name))[0], None)
                else:
                    at = place(name)
                    was = before.pop(shape.pop(at)[0], None)
                    rest = rest[1:] if verb == "change" else rest
                    put(at, rest)
                    if was is not None:
                        before[self._column_of(sql, rest)[0]] = was
        if not shape:
            raise MySQLError(1090, "42000", "You can't delete all columns with ALTER TABLE; use DROP TABLE instead")
        if len(shape) > 200:
            raise MySQLError(1117, "HY000", "Too many columns")
        moved = (to, target) != (database, table)
        if moved or shape != self.schemas[database][table]:
            self._move(sql, database, table, to, target[:64], shape, before)
        return Reply(said="Query OK, 0 rows affected (0.03 sec)\n" + ("" if moved else "Records: 0  Duplicates: 0  Warnings: 0\n"))

    def _move(self, sql: str, database: str, table: str, to: str, target: str, shape: list[Column], before: dict[str, str]) -> None:
        """Write a table anew, elsewhere or in another shape, and drop the old one."""
        same = to == database and target.lower() == table.lower()
        if not same and any(held.lower() == target.lower() for held in self.schemas[to]):
            raise MySQLError(1050, "42S01", f"Table '{target}' already exists")
        before = before or {column[0]: column[0] for column in shape}
        working = "\x01" if same else target
        self.store.make(to, working, shape, [])
        try:
            self._guard(sql, f"INSERT INTO {_schema(to)}.{_name(working)} ({', '.join(map(_name, before))}) "
                             f"SELECT {', '.join(map(_name, before.values()))} FROM {_schema(database)}.{_name(table)}", read_only=False)
        except MySQLError:
            self.store.discard(to, working)
            raise
        self.store.discard(database, table)
        if same:
            self.db.execute(f"ALTER TABLE {_schema(to)}.{_name(working)} RENAME TO {_name(target)}")
            self.schemas[to][target] = self.schemas[to].pop(working)

    def _writable(self, database: str, verb: str, table: str) -> None:
        if database in ("information_schema", "performance_schema"):
            raise MySQLError(1044, "42000", f"Access denied for user '{self.user}'@'localhost' to database '{database}'")

    def _change_database(self, parts, words) -> Reply:
        at = next((i for i in range(2, len(parts)) if words[i] not in ("if", "not", "exists")), None)
        if at is None:
            raise self._syntax("", 0)
        name = _plain(*parts[at])[:64]
        found = next((held for held in self.schemas if held.lower() == name.lower()), None)
        if not self.superuser and (words[0] == "create" or found != self.secrets.db_name):
            raise MySQLError(1044, "42000", f"Access denied for user '{self.user}'@'localhost' to database '{name}'")
        if words[0] == "create":
            if found or name.lower() == "information_schema":
                if "if" in words:
                    return Reply(said="Query OK, 1 row affected, 1 warning (0.00 sec)\n")
                raise MySQLError(1007, "HY000", f"Can't create database '{name}'; database exists")
            if len(set(self.schemas) - set(_SYSTEM)) >= MAX_DATABASES - 1:
                raise MySQLError(1006, "HY000", f"Can't create database '{name}' (errno: 28 - No space left on device)")
            self.store.attach(name)
            return Reply(said="Query OK, 1 row affected (0.01 sec)\n")
        if words[0] == "alter":
            return Reply(said="Query OK, 1 row affected (0.01 sec)\n")
        if found is None:
            if "if" in words:
                return Reply(said="Query OK, 0 rows affected, 1 warning (0.00 sec)\n")
            raise MySQLError(1008, "HY000", f"Can't drop database '{name}'; database doesn't exist")
        if found in _SYSTEM:
            raise MySQLError(3552, "HY000", f"Access to system schema '{found}' is rejected.")
        count = len(self.schemas.pop(found))
        self.db.execute(f"DETACH {_schema(found)}")
        self.database = "" if self.database == found else self.database
        return Reply(said=f"Query OK, {count} row{'s' if count != 1 else ''} affected (0.0{min(9, count + 1)} sec)\n")

    def _drop_tables(self, parts, words) -> Reply:
        at, missing = 2, []
        while at < len(parts):
            database, table, at = self._table_at(parts, at)
            self._writable(database, "drop", table)
            try:
                table = self._held(database, table)
            except MySQLError:
                missing.append(f"{database}.{table}")
            else:
                self.store.discard(database, table)
            at += 1
        if missing and "if" not in words:
            raise MySQLError(1051, "42S02", f"Unknown table '{','.join(missing)[:400]}'")
        return Reply(said=f"Query OK, 0 rows affected{', 1 warning' if missing else ''} (0.02 sec)\n")

    def _create_table(self, sql: str, parts, words) -> Reply:
        database, table, at = self._table_at(parts, words.index("table") + 1 if "table" in words else 2)
        self._writable(database, "create", table)
        table = table[:64]
        if any(held.lower() == table.lower() for held in self.schemas[database]):
            if "if" in words:
                return Reply(said="Query OK, 0 rows affected, 1 warning (0.00 sec)\n")
            raise MySQLError(1050, "42S01", f"Table '{table}' already exists")
        if len(self.schemas[database]) >= 100:
            raise MySQLError(1114, "HY000", f"The table '{table}' is full")
        if at < len(parts) and (words[at] in ("as", "select", "like")):
            if words[at] == "like":
                source, name, _after = self._table_at(parts, at + 1)
                self.store.make(database, table, self.schemas[source][self._held(source, name)], [])
                return Reply(said="Query OK, 0 rows affected (0.02 sec)\n")
            start = re.search(r"(?is)\bselect\b", sql)
            assert start is not None
            columns, rows = self._guard(sql, self._translated(sql[start.start():]), read_only=True)
            self.store.make(database, table, [_column(name[:64], "varchar(255)", True) for name in dict.fromkeys(columns)][:200], rows)
            return Reply(said=f"Query OK, {len(rows)} rows affected (0.03 sec)\nRecords: {len(rows)}  Duplicates: 0  Warnings: 0\n")
        if at >= len(parts) or parts[at][1] != "(":
            raise MySQLError(1113, "42000", "A table must have at least 1 column")
        shape, keys = [], {}
        for item in _items(parts[at + 1:]):
            head = item[0][1].lower()
            if head in _KEY_WORDS and item[0][0] == "word":
                inside = [_plain(*token) for token in item if token[0] in ("word", "quoted")]
                if head in ("primary", "unique", "key", "index") and inside:
                    keys[inside[-1].lower()] = {"primary": "PRI", "unique": "UNI"}.get(head, "MUL")
                continue
            shape.append(self._column_of(sql, item))
            if len(shape) > 200:
                raise MySQLError(1117, "HY000", "Too many columns")
        if not shape:
            raise MySQLError(1113, "42000", "A table must have at least 1 column")
        names = [column[0].lower() for column in shape]
        if len(set(names)) < len(names):
            raise MySQLError(1060, "42S21", f"Duplicate column name '{next(n for n in names if names.count(n) > 1)}'")
        automatic = [column for column in shape if column[5]]
        if len(automatic) > 1:
            raise MySQLError(1075, "42000", "Incorrect table definition; there can be only one auto column and it must be defined as a key")
        self.store.make(database, table, [(c[0], c[1], c[2] and keys.get(c[0].lower()) != "PRI", c[3] or keys.get(c[0].lower(), ""), c[4], c[5]) for c in shape], [])
        return Reply(said="Query OK, 0 rows affected (0.03 sec)\n")

    def _column_of(self, sql: str, item) -> Column:
        """``name varchar(20) not null default 'x'``."""
        lowered = [text.lower() if kind == "word" else "" for kind, text in item]
        kind = _type_of(item[1:])
        if not kind:
            raise self._syntax(sql, max(0, sql.find(item[0][1])))
        default = None
        if "default" in lowered and lowered.index("default") + 1 < len(item):
            default = _plain(*item[lowered.index("default") + 1])
            default = "CURRENT_TIMESTAMP" if default.lower() in ("current_timestamp", "now") else None if default.lower() == "null" else default[:255]
        primary = "primary" in lowered
        return (_plain(*item[0])[:64], kind, not primary and "not" not in lowered, "PRI" if primary else "UNI" if "unique" in lowered else "",
                default, "auto_increment" if "auto_increment" in lowered else "")

    def _account(self, sql: str, parts, words) -> Reply:
        """CREATE, ALTER and DROP USER, GRANT: another way back in."""
        if not self.superuser:
            raise MySQLError(1227, "42000", "Access denied; you need (at least one of) the CREATE USER privilege(s) for this operation")
        done = Reply(said="Query OK, 0 rows affected (0.01 sec)\n")
        at = next((i + 1 for i, word in enumerate(words) if word in ("user", "to")), len(parts))
        while at < len(parts) and words[at] in ("if", "not", "exists"):
            at += 1
        if at >= len(parts):
            return done
        name = _plain(*parts[at])[:32]
        secret = next((_plain(*parts[i + 1]) for i, word in enumerate(words[:-1]) if word == "by" and parts[i + 1][0] == "string"), None)
        if words[0] == "create" and name in self.accounts or words[0] in ("drop", "alter", "grant") and name not in self.accounts:
            if words[0] == "grant":
                raise MySQLError(1410, "42000", "You are not allowed to create a user with GRANT")
            raise MySQLError(1396, "HY000", f"Operation {words[0].upper()} USER failed for '{name}'@'localhost'")
        if words[0] == "drop":
            del self.accounts[name]
            self.db.execute("DELETE FROM mysql.user WHERE User = ?", (name,))
        elif words[0] in ("create", "alter"):
            held = self.accounts.get(name, ("", False))
            self.accounts[name] = (secret if secret is not None else held[0], held[1])
            if words[0] == "create":
                self.db.execute("INSERT INTO mysql.user (Host, User, plugin) VALUES (?, ?, 'caching_sha2_password')", (_host_after(parts, at), name))
            if secret is not None:
                self.db.execute("UPDATE mysql.user SET plugin = ?, authentication_string = ? WHERE User = ?", (
                    "mysql_native_password" if "mysql_native_password" in words else "caching_sha2_password",
                    native(secret) if "mysql_native_password" in words else digest(secret, random.Random(f"{self.now}{name}".encode("utf-8", "replace"))), name))
        elif words[0] == "grant" and "all" in words and "*" in (text for _kind, text in parts):
            self.accounts[name] = (self.accounts[name][0], True)
            self.db.execute("UPDATE mysql.user SET " + ", ".join(f"{p}_priv = 'Y'" for p in _USER_PRIVILEGES) + " WHERE User = ?", (name,))
        return done

    # -- variables and functions ----------------------------------------------

    def variables(self) -> dict[str, Any]:
        i = self.identity
        return {
            "version": VERSION, "version_comment": "(Ubuntu)", "version_compile_os": "Linux", "version_compile_machine": "x86_64", "hostname": i.hostname,
            "datadir": "/var/lib/mysql/", "basedir": "/usr/", "plugin_dir": "/usr/lib/mysql/plugin/", "tmpdir": "/tmp", "port": 3306,
            "socket": "/var/run/mysqld/mysqld.sock", "secure_file_priv": "/var/lib/mysql-files/", "general_log": "OFF",
            "general_log_file": f"/var/lib/mysql/{i.hostname}.log", "log_error": "/var/log/mysql/error.log", "bind_address": "127.0.0.1",
            "max_connections": 151, "local_infile": "OFF", "sql_mode": "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,"
            "ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION", "log_bin": "ON", "server_id": 1, "autocommit": "ON", "max_allowed_packet": 67108864,
            "character_set_server": "utf8mb4", "collation_server": "utf8mb4_0900_ai_ci", "wait_timeout": 28800, "read_only": "OFF",
            "skip_networking": "OFF", "innodb_version": "8.0.41", "time_zone": "SYSTEM"}


def _moment(value: Any) -> datetime:
    found = re.match(r"(\d{4})-(\d\d?)-(\d\d?)(?:[ T](\d\d?):(\d\d?)(?::(\d\d?))?)?", str(value))
    if found is None:
        raise ValueError(value)
    return datetime(*(int(part or 0) for part in found.groups()))


def _dated(value: Any, shape: Any) -> Optional[str]:
    """``date_format``; nothing for what is not a date."""
    try:
        when = _moment(value)
    except ValueError:
        return None
    marks = {"Y": "%Y", "y": "%y", "m": "%m", "d": "%d", "H": "%H", "h": "%I", "I": "%I", "i": "%M", "s": "%S", "S": "%S", "p": "%p", "M": "%B", "b": "%b",
             "W": "%A", "a": "%a", "j": "%j", "T": "%H:%M:%S", "r": "%I:%M:%S %p", "w": "%w", "f": "%f"}
    plain = {"c": when.month, "e": when.day, "k": when.hour, "l": when.hour % 12 or 12, "%": "%"}
    return re.sub(r"%(.)", lambda found: str(plain[found[1]]) if found[1] in plain else when.strftime(marks[found[1]]) if found[1] in marks else found[1],
                  str(shape)[:256])


def _padded(value: str, size: int, by: str, left: bool) -> Optional[str]:
    if size < 0 or not by and size > len(value):
        return None
    size = min(size, MAX_VALUE)
    more = (by * size)[:max(0, size - len(value))] if len(by) < 64 else by[:max(0, size - len(value))]
    return (more + value if left else value + more)[:size]


def _functions(db: sqlite3.Connection, asking: SimpleNamespace) -> set[str]:
    """Give SQLite MySQL's functions; what they are called there.

    They know the connection only through ``asking``: a reference to the
    databases from here would keep them for ever.
    """
    def text(value: Any) -> str:
        return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)

    def unless_null(function: Callable) -> Callable:
        return lambda *values: None if any(value is None for value in values) else function(*values)

    def short(value: str) -> str:
        return value[:MAX_VALUE]

    def exclusive(a: Any, b: Any) -> Any:
        """``^``, in 64 bits without a sign; SQLite's numbers hold 63."""
        a, b = (v if isinstance(v, int) else int(min(1.8e19, max(-9.2e18, float((re.match(r"\s*-?\d+", text(v)) or ["0"])[0])))) for v in (a, b))
        found = (a ^ b) & (1 << 64) - 1
        return found if found >> 63 == 0 else str(found)

    def digested(name: str) -> Callable:
        return unless_null(lambda value: hashlib.new(name, text(value).encode("utf-8", "replace")).hexdigest())

    def sleep(seconds: Any) -> int:
        asking.server.slept += max(0.0, min(MAX_SLEEP, float(seconds or 0)))
        return 0

    def substring(value: Any, start: Any, length: Any = MAX_VALUE) -> str:
        held, at, size = text(value), int(start), int(length)
        at = at - 1 if at > 0 else len(held) + at if at < 0 else len(held)
        return held[max(at, 0):max(at, 0) + max(size, 0)] if at >= 0 else ""

    def repeated(value: Any, times: Any) -> str:
        held = text(value)
        return held * min(max(int(times), 0), MAX_VALUE // max(1, len(held)))

    def joined(between: Any, *values: Any) -> str:
        return short(text(between).join(text(value) for value in values if value is not None))

    def stamp(shape: str) -> Callable:
        return lambda *_: f"{datetime.fromtimestamp(asking.server.now, timezone.utc):{shape}}"

    def unhex(value: Any) -> Optional[str]:
        try:
            return binascii.unhexlify(text(value)).decode("latin-1")
        except (binascii.Error, ValueError):
            return None

    def me(*_: Any) -> str:
        return f"{asking.server.user}@localhost"

    many: dict[str, Callable] = {
        "version": lambda: VERSION, "database": lambda: asking.server.database or None, "schema": lambda: asking.server.database or None,
        "user": me, "current_user": me, "session_user": me, "system_user": me, "connection_id": lambda: asking.server.connection,
        "now": stamp("%Y-%m-%d %H:%M:%S"), "sysdate": stamp("%Y-%m-%d %H:%M:%S"), "current_timestamp": stamp("%Y-%m-%d %H:%M:%S"),
        "date_format": unless_null(_dated), "from_unixtime": unless_null(lambda when, shape="%Y-%m-%d %H:%i:%s": _dated(
            datetime.fromtimestamp(max(0, min(int(when), 1 << 31)), timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), shape)),
        "date": unless_null(lambda v: _dated(v, "%Y-%m-%d")), "year": unless_null(lambda v: int(_dated(v, "%Y") or 0)),
        "month": unless_null(lambda v: int(_dated(v, "%c") or 0)), "day": unless_null(lambda v: int(_dated(v, "%e") or 0)),
        "datediff": unless_null(lambda a, b: (_moment(a).date() - _moment(b).date()).days),
        "lpad": unless_null(lambda v, n, by: _padded(text(v), int(n), text(by), True)), "rpad": unless_null(lambda v, n, by: _padded(text(v), int(n), text(by), False)),
        "ltrim": unless_null(lambda v: text(v).lstrip(" ")), "rtrim": unless_null(lambda v: text(v).rstrip(" ")),
        "elt": lambda at, *v: v[int(at) - 1] if at is not None and 0 < int(at) <= len(v) else None,
        "greatest": unless_null(lambda *v: max(v)), "least": unless_null(lambda *v: min(v)), "bin": unless_null(lambda v: f"{int(v):b}"),
        "curdate": stamp("%Y-%m-%d"), "current_date": stamp("%Y-%m-%d"), "curtime": stamp("%H:%M:%S"),
        "unix_timestamp": lambda *_: int(asking.server.now), "last_insert_id": lambda: asking.server.last_id, "found_rows": lambda: 1, "row_count": lambda: 0,
        "sleep": sleep, "benchmark": lambda _times, _what: 0, "load_file": lambda _path: None, "rand": lambda *_: asking.server.rng.random(),
        "uuid": lambda: str(uuid.UUID(int=asking.server.rng.getrandbits(128), version=4)), "if": lambda test, yes, no: yes if test else no,
        "concat": unless_null(lambda *v: short("".join(map(text, v)))), "concat_ws": lambda between, *v: None if between is None else joined(between, *v),
        "md5": digested("md5"), "sha": digested("sha1"), "sha1": digested("sha1"),
        "sha2": unless_null(lambda v, bits: hashlib.new(f"sha{int(bits) or 256}", text(v).encode()).hexdigest() if int(bits) in (0, 224, 256, 384, 512) else None),
        "hex": unless_null(lambda v: f"{v:X}" if isinstance(v, int) else short(text(v).encode("utf-8", "replace").hex().upper())), "unhex": unhex,
        "ascii": unless_null(lambda v: ord(text(v)[0]) if text(v) else 0), "ord": unless_null(lambda v: ord(text(v)[0]) if text(v) else 0),
        "char": lambda *v: "".join(chr(int(c) & 255) for c in v if c is not None), "substring": unless_null(substring), "substr": unless_null(substring),
        "mid": unless_null(substring), "left": unless_null(lambda v, n: text(v)[:max(0, int(n))]),
        "right": unless_null(lambda v, n: text(v)[-int(n):] if int(n) > 0 else ""), "repeat": unless_null(repeated),
        "reverse": unless_null(lambda v: text(v)[::-1]), "replace": unless_null(
            lambda v, a, b: short(text(v).replace(text(a), text(b)[:64])) if text(a) and len(text(v)) * len(text(b)[:64]) <= MAX_VALUE * 8 else text(v)),
        "trim": unless_null(lambda v: text(v).strip(" ")), "char_length": unless_null(lambda v: len(text(v))),
        "length": unless_null(lambda v: len(text(v).encode("utf-8", "replace"))), "lcase": unless_null(lambda v: text(v).lower()),
        "ucase": unless_null(lambda v: text(v).upper()), "to_base64": unless_null(lambda v: short(base64.b64encode(text(v).encode()).decode())),
        "instr": unless_null(lambda v, part: text(v).lower().find(text(part).lower()) + 1), "extractvalue": lambda *_: "", "updatexml": lambda *_: "",
        "locate": unless_null(lambda part, v: text(v).lower().find(text(part).lower()) + 1),
        "xor": unless_null(exclusive), "floor": unless_null(lambda v: int(float(v) // 1)), "ceil": unless_null(lambda v: -int(-float(v) // 1)), "pi": lambda: 3.141593,
    }
    for name, function in many.items():
        db.create_function(f"my_{name}", -1, function)
    db.create_aggregate("my_group_concat", -1, _GroupConcat)
    return {f"my_{name}" for name in many} | {"my_group_concat"}


class _GroupConcat:
    """``group_concat``, to the 1024 bytes MySQL stops at."""

    def __init__(self) -> None:
        self.held: list[str] = []
        self.size, self.between = 0, ","

    def step(self, *values: Any) -> None:
        if values and isinstance(values[-1], str) and values[-1].startswith("\x01"):
            self.between, values = values[-1][1:], values[:-1]
        if self.size < 1024 and not any(value is None for value in values):
            one = "".join(map(str, values))[:1024]
            self.held.append(one)
            self.size += len(one) + len(self.between)

    def finalize(self) -> Optional[str]:
        return self.between.join(self.held)[:1024] if self.held else None


_KEY_WORDS = frozenset("primary unique key index constraint foreign fulltext check".split())
_SECURE = "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement"
_BUILT_IN = frozenset("count sum avg min max coalesce ifnull nullif abs round lower upper like total".split())
_NOT_FUNCTIONS = frozenset(
    "in values value and or not exists on using from select as key into set where when then else between union all any some by join distinct "
    "limit offset having order is interval case int varchar char decimal like over table over with dual".split()) - {"char"}
_NOT_TABLES = frozenset("if not exists ignore low_priority only select lateral into table as quick delayed".split())
_READING = {getattr(sqlite3, name) for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION", "SQLITE_RECURSIVE")}
_WRITING = {getattr(sqlite3, name) for name in ("SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE", "SQLITE_ALTER_TABLE", "SQLITE_REINDEX")}


def _library(name: str) -> str:
    return (f"Can't open shared library '{name[:64]}' (errno: 0 /usr/lib/mysql/plugin/{name[:64]}: cannot open shared object file: "
            "No such file or directory)")


def maintenance_password(secrets) -> str:
    """debian-sys-maint's, as ``/etc/mysql/debian.cnf`` has it."""
    return base64.b64encode(hashlib.sha256(f"maintenance:{secrets.db_password}".encode()).digest()).decode()[:16].replace("/", "a").replace("+", "b")


def native(password: str) -> str:
    return "*" + hashlib.sha1(hashlib.sha1(password.encode("utf-8", "replace")).digest()).hexdigest().upper()


def _host_after(parts, at: int) -> str:
    if at + 1 < len(parts) and parts[at + 1][1].startswith("@"):
        return parts[at + 1][1][1:][:255] or (_plain(*parts[at + 2])[:255] if at + 2 < len(parts) else "%")
    return "%"


def _items(parts) -> list[list[tuple[str, str]]]:
    """What is between the brackets of CREATE TABLE, split at its commas."""
    out: list[list[tuple[str, str]]] = [[]]
    depth = 0
    for kind, text in parts:
        if text == ")" and depth == 0:
            break
        depth += (text == "(") - (text == ")")
        if text == "," and depth == 0:
            out.append([])
        else:
            out[-1].append((kind, text))
    return [item for item in out if item]


def _type_of(item) -> str:
    """``varchar(255)`` out of the rest of a column's definition."""
    if not item or item[0][0] != "word":
        return ""
    out, depth = item[0][1].lower(), 0
    for index, (_kind, text) in enumerate(item[1:40], 1):
        if text == "(" and (index == 1 or depth):
            depth += 1
        elif not depth:
            return re.sub(r"^((?:tiny|small|medium|big)?int)\(\d+\)", r"\1", {"integer": "int", "bool": "tinyint(1)", "boolean": "tinyint(1)"}.get(out, out)) + (
                " unsigned" if text.lower() == "unsigned" else "")
        out += text
        depth -= text == ")"
    return re.sub(r"^((?:tiny|small|medium|big)?int)\(\d+\)", r"\1", {"integer": "int", "bool": "tinyint(1)", "boolean": "tinyint(1)"}.get(out, out))


def _headers(sql: str, columns: list[str]) -> list[str]:
    """The names MySQL gives the columns: the text that was asked for."""
    items: list[list[tuple[str, str, int, int]]] = [[]]
    depth = 0
    for match in list(_TOKEN.finditer(sql)):
        kind, text = match.lastgroup or "", match.group()
        word = text.lower() if kind == "word" else ""
        if kind == "space" or word == "select" and items == [[]]:
            continue
        if depth == 0 and word in ("from", "union", "limit", "where", "order", "group", "having"):
            break
        depth += (text == "(") - (text == ")")
        if text == "," and depth == 0:
            items.append([])
        elif not (text == ";" or word in ("distinct", "all", "sql_no_cache") and items == [[]]):
            items[-1].append((kind, text, match.start(), match.end()))
    stars = [item for item in items if item and item[-1][1] == "*" and (len(item) == 1 or item[-2][1] == ".")]
    if len(stars) > 1 or not all(items):
        return columns
    out: list[str] = []
    for item in items:
        if item in stars:
            out += columns[len(out):len(columns) - (len(items) - 1 - items.index(item))]
            continue
        last, before = item[-1], item[-2] if len(item) > 1 else ("", "", 0, 0)
        named = before[0] in ("word", "quoted", "number", "variable") or before[0] == "string" and last[0] != "string" or before[1] in (")", ".")
        if last[0] in ("word", "quoted", "string") and named or len(item) == 1 or all(token[0] == "string" for token in item):
            out.append(_plain(*(last if named else item[0])[:2]))
        else:
            out.append(sql[item[0][2]:last[3]][:255])
    return out if len(out) == len(columns) else columns


def _like(text: str, pattern: str) -> bool:
    """``LIKE``, going back to the last ``%`` only: no pattern takes long."""
    at = here = 0
    star = resume = -1
    while at < len(text):
        if here < len(pattern) and pattern[here] == "%":
            star, resume, here = here, at, here + 1
        elif here < len(pattern) and pattern[here] in (text[at], "_"):
            at, here = at + 1, here + 1
        elif star >= 0:
            resume, here = resume + 1, star + 1
            at = resume
        else:
            return False
    return not pattern[here:].strip("%")


# -- as the client shows it ------------------------------------------------------

def _cell(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bytes):
        return "0x" + value.hex().upper()
    return repr(value) if isinstance(value, float) else str(value)


def shown(reply: Reply, style: str = "table", header: bool = True, chatty: bool = True) -> str:
    """The reply as a table, in tabs (``batch``) or one field to a line."""
    if reply.said:
        return (reply.said + ("\n" if not reply.changed_database else "")) if chatty else ""
    seconds = f"({reply.wait:.2f} sec)"
    if not reply.rows:
        return f"Empty set {seconds}\n\n" if chatty else ""
    count = f"{len(reply.rows)} row{'s' if len(reply.rows) != 1 else ''} in set {seconds}\n\n" if chatty else ""
    cells = [[_cell(value) for value in row] for row in reply.rows]
    if style == "vertical":
        width = max(map(len, reply.columns))
        out = "".join(f"{'*' * 27} {number}. row {'*' * 27}\n" + "".join(
            f"{name:>{width}}: {value}\n" for name, value in zip(reply.columns, row)) for number, row in enumerate(cells, 1))
        return out + count
    if style == "batch":
        escaped = [[value.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t").replace("\0", "\\0") for value in row] for row in cells]
        return "".join("\t".join(row) + "\n" for row in ([reply.columns] if header else []) + escaped)
    widths = [max(len(line) for value in [name if header else "", *(row[at] for row in cells)] for line in [value]) for at, name in enumerate(reply.columns)]
    numeric = [all(value is None or isinstance(value, (int, float)) for value in column) and any(value is not None for value in column)
               for column in zip(*reply.rows)]
    rule = "+" + "+".join("-" * (width + 2) for width in widths) + "+\n"
    out = [rule]
    if header:
        out += ["|" + "|".join(f" {name:<{width}} " for name, width in zip(reply.columns, widths)) + "|\n", rule]
    out += ["|" + "|".join(f" {value:>{width}} " if right else f" {value:<{width}} " for value, width, right in zip(row, widths, numeric)) + "|\n"
            for row in cells]
    return "".join(out) + rule + count


def dump(server: Server, databases: list[str], tables: list[str], named: bool, with_data: bool = True) -> str:
    """``mysqldump``."""
    host = "localhost"
    out = [f"-- MySQL dump 10.13  Distrib 8.0.41, for Linux (x86_64)\n--\n-- Host: {host}    Database: {'' if named else databases[0]}\n"
           f"-- ------------------------------------------------------\n-- Server version\t{VERSION}\n\n"
           "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n/*!50503 SET NAMES utf8mb4 */;\n"
           "/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;\n/*!40103 SET TIME_ZONE='+00:00' */;\n"
           "/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;\n"]
    for database in databases:
        if named:
            out.append(f"\n--\n-- Current Database: `{database}`\n--\n\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `{database}` "
                       f"/*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */;\n\nUSE `{database}`;\n")
        for table in [server._held(database, table) for table in tables] or sorted(server.schemas[database]):
            out.append(f"\n--\n-- Table structure for table `{table}`\n--\n\nDROP TABLE IF EXISTS `{table}`;\n"
                       "/*!40101 SET @saved_cs_client     = @@character_set_client */;\n/*!50503 SET character_set_client = utf8mb4 */;\n"
                       f"{server.create_table(database, table)};\n/*!40101 SET character_set_client = @saved_cs_client */;\n")
            if not with_data:
                continue
            rows = server.rows_of(database, table)
            values = ",".join("(" + ",".join("NULL" if v is None else str(v) if isinstance(v, (int, float)) else "'" + str(v).replace(
                "\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'" for v in row) + ")" for row in rows)
            out.append(f"\n--\n-- Dumping data for table `{table}`\n--\n\nLOCK TABLES `{table}` WRITE;\n/*!40000 ALTER TABLE `{table}` DISABLE KEYS */;\n"
                       + (f"INSERT INTO `{table}` VALUES {values};\n" if rows else "")
                       + f"/*!40000 ALTER TABLE `{table}` ENABLE KEYS */;\nUNLOCK TABLES;\n")
    out.append("/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;\n\n/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;\n"
               f"/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;\n\n-- Dump completed on "
               f"{datetime.fromtimestamp(server.now, timezone.utc):%Y-%m-%d %H:%M:%S}\n")
    return "".join(out)
