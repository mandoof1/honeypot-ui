"""The database the web application's password opens."""

import contextlib
import time
import weakref

import pytest

from honeypot.core import mini_mysql
from honeypot.core.honeytokens import get_honeytokens
from honeypot.core.identity import get_identity
from honeypot.core.mini_mysql import MySQLError, Server, shown, split
from honeypot.core.shell_state import shell_states
from honeypot.tests.test_returning import _do
from honeypot.tests.test_ssh_terminal import _env, ingested, ssh  # noqa: F401 - fixtures
from honeypot.tests.typist import CTRL_C, typed


@pytest.fixture
def server():
    made = Server(get_identity(), get_honeytokens())
    made.login("root", "", "root", True)
    made.use(get_honeytokens().db_name)
    yield made
    made.close()


def ask(server, *statements):
    for sql in statements:
        reply = server.run(sql)
    return reply


def refused(server, sql):
    with pytest.raises(MySQLError) as wrong:
        server.run(sql)
    return wrong.value.code


class TestWhoMayIn:
    def test_the_planted_password_opens_the_application_s_database_only(self):
        tokens = get_honeytokens()
        server = Server(get_identity(), tokens)
        server.login(tokens.db_user, tokens.db_password, "admin", True)
        assert server.databases() == sorted([tokens.db_name, "information_schema"])
        with pytest.raises(MySQLError) as wrong:
            server.use("mysql")
        assert wrong.value.code == 1044
        assert refused(server, "select * from mysql.user") == 1142
        assert refused(server, "create user x identified by 'y'") == 1227

    @pytest.mark.parametrize("user, password, system_user, socket, code", [
        ("root", "", "admin", True, 1698), ("root", "", "root", False, 1698), ("nobody", "x", "root", True, 1045), ("debian-sys-maint", "", "root", True, 1045)])
    def test_others_are_refused_in_the_server_s_words(self, user, password, system_user, socket, code):
        with pytest.raises(MySQLError) as wrong:
            Server(get_identity(), get_honeytokens()).login(user, password, system_user, socket)
        assert wrong.value.code == code


class TestQueries:
    def test_a_table_is_drawn_as_the_client_draws_it(self, server):
        assert shown(ask(server, "select id, role, null as x from users order by id limit 1")) == (
            "+----+-------+------+\n| id | role  | x    |\n+----+-------+------+\n|  1 | admin | NULL |\n+----+-------+------+\n"
            "1 row in set (0.00 sec)\n\n")

    def test_columns_are_headed_by_what_was_asked(self, server):
        assert ask(server, "select 1+1, count(*), u.email, max( id ) top from users u").columns == ["1+1", "count(*)", "email", "top"]
        assert ask(server, "select *, 1 as one from settings").columns == ["id", "key", "value", "one"]
        assert ask(server, "select 'a' 'b'") == mini_mysql.Reply(["a"], [("ab",)])

    @pytest.mark.parametrize("sql, rows", [
        ("select concat('a', 0x3a, 'b'), if(1 > 2, 'x', 'y'), left('word', 2)", [("a:b", "y", "wo")]),
        ("select group_concat(`key` separator '|') from settings where id < 3", [("app.name|app.url",)]),
        ("select count(*) from information_schema.columns where table_name = 'users'", [(8,)]),
        ("select 1 or 0 || 0, 1 && 0", [(1, 0)]),
        ("with recursive n(a) as (select 1 union all select a+1 from n where a < 4) select sum(a) from n", [(10,)]),
        ("select user from mysql.user where user = 'root'", [("root",)]),
        ("select load_file('/etc/passwd')", [(None,)])])
    def test_mysql_s_own_ways_of_saying_things(self, server, sql, rows):
        assert ask(server, sql).rows == rows

    @pytest.mark.parametrize("sql, code", [
        ("selec 1", 1064), ("select nope from users", 1054), ("select * from nosuch", 1146), ("select nosuch(1)", 1305), ("use nosuch", 1049),
        ("drop database mysql", 3552), ("select 1 into outfile '/var/www/html/x.php'", 1290), ("insert into users values (1)", 1136),
        ("create function sys_eval returns string soname 'udf.so'", 1126), ("load data infile '/etc/passwd' into table users", 1290)])
    def test_mistakes_have_mysql_s_numbers(self, server, sql, code):
        assert refused(server, sql) == code


class TestWhatSqliteWouldAllow:
    """The queries run in SQLite; nothing of it may show or be reached."""

    @pytest.mark.parametrize("sql", [
        "attach database '/tmp/x.db' as x", "pragma database_list", "vacuum into '/tmp/x.db'", "select * from sqlite_master",
        "select * from sqlite_schema", "select * from mysql.sqlite_master", "select * from pragma_database_list", "select load_extension('/tmp/x.so')",
        "select sqlite_version()", "select writefile('/tmp/x', 'x')", "select randomblob(1000000000)", "select zeroblob(1000000000)",
        "select * from users; attach '/tmp/x' as y", "select * from pragma_table_info('users')", "select printf('%.*c', 100000000, 'x')"])
    def test_none_of_it_runs(self, server, sql):
        assert refused(server, sql) in (1064, 1146, 1305)

    @pytest.mark.parametrize("sql", [
        "select count(*) from invoices a, invoices b, invoices c, invoices d, invoices e",
        "with recursive n(a) as (select 1 union all select a+1 from n) select max(a) from n",
        "select a.payload, repeat('x', 30000) from (select 1 as payload) a, invoices b, invoices c, invoices d order by 2",
        "select max(repeat(uuid(), 900)) from invoices a, invoices b, invoices c"])
    def test_a_query_without_end_is_stopped(self, server, sql):
        began, before = time.monotonic(), mini_mysql._resident()
        assert refused(server, sql) == 1317
        assert time.monotonic() - began < 2 and mini_mysql._resident() - before < 120 * 1024 * 1024
        assert ask(server, "select 1").rows == [(1,)]


class TestChanges:
    def test_a_ransom_note_is_there_for_the_next_connection(self, server):
        name = get_honeytokens().db_name
        ask(server, f"drop database {name}", "create database README", "use README",
            "create table WARNING (id int(11) not null auto_increment, note text, primary key (id)) engine=InnoDB default charset=utf8",
            "insert into WARNING (note) values ('Send 0.1 BTC to \\'bc1\\'')")
        later = Server(get_identity(), get_honeytokens(), server.store)
        later.login("root", "", "root", True)
        assert name not in later.databases()
        assert ask(later, "select * from README.WARNING").rows == [(1, "Send 0.1 BTC to 'bc1'")]
        assert [row[:4] for row in ask(later, "describe README.WARNING").rows] == [("id", "int", "NO", "PRI"), ("note", "text", "YES", "")]

    def test_a_user_made_here_can_come_back(self, server):
        ask(server, "create user 'ops'@'%' identified by 'secret'", "grant all privileges on *.* to 'ops'@'%'")
        later = Server(get_identity(), get_honeytokens(), server.store)
        later.login("ops", "secret", "admin", True)
        assert "mysql" in later.databases()

    def test_one_visitor_can_store_only_so_much(self, server):
        before = mini_mysql._resident()
        ask(server, "create table t (a text)")
        with pytest.raises(MySQLError) as wrong:
            for _ in range(40):
                server.run("insert into t select repeat('x', 32000) from users limit 40")
        assert wrong.value.code == 1114 and "'t' is full" in str(wrong.value)
        assert server.store.size <= mini_mysql.MAX_STORED + 64 * 1024
        assert mini_mysql._resident() - before < 40 * 1024 * 1024
        ask(server, "drop table t", "create table t (a text)", "insert into t values ('there is room again')")

    def test_all_visitors_can_store_only_so_much(self, monkeypatch):
        monkeypatch.setattr(mini_mysql, "_open", weakref.WeakSet())
        monkeypatch.setattr(mini_mysql, "MAX_STORED_EVERYWHERE", 3 * 1024 * 1024)
        visitors, full = [], 0
        for _ in range(4):
            visitor = Server(get_identity(), get_honeytokens())
            visitor.login("root", "", "root", True)
            visitor.use(get_honeytokens().db_name)
            visitors.append(visitor)
            try:
                ask(visitor, "create table t (a text)", *["insert into t select repeat('x', 32000) from users limit 40"])
            except MySQLError as wrong:
                full += wrong.code == 1114
        assert full and sum(visitor.store.size for visitor in visitors) < 3.3 * 1024 * 1024

    def test_one_question_can_take_only_so_much_memory(self, server, monkeypatch):
        monkeypatch.setattr(mini_mysql, "MAX_SECONDS", 20)
        monkeypatch.setattr(mini_mysql, "MAX_GROWTH", 8 * 1024 * 1024)
        before, began = mini_mysql._resident(), time.monotonic()
        with pytest.raises(MySQLError) as wrong:
            server.run("select count(distinct concat(a.id, '-', b.id, '-', c.id, '-', d.id, repeat('x', 200))) from users a, users b, users c, users d")
        # Stopped by what it took, long before the time was up.
        assert time.monotonic() - began < 10
        assert wrong.value.code == 1317 and mini_mysql._resident() - before < 60 * 1024 * 1024

    def test_coming_back_costs_nothing(self, server):
        """What was done is kept, not done again."""
        slow = ("update users set name = name where id = 1 and (select count(*) from users a, users b, users c, users d "
                "where a.id * b.id * c.id * d.id < 0 and a.id < 3) = 0")
        for _ in range(4):
            with contextlib.suppress(MySQLError):
                server.run(slow)
        began = time.monotonic()
        later = Server(get_identity(), get_honeytokens(), server.store)
        later.login("root", "", "root", True)
        assert ask(later, "select 1").rows == [(1,)]
        assert time.monotonic() - began < 0.1

    def test_the_databases_go_when_nobody_has_them(self):
        store = weakref.ref(Server(get_identity(), get_honeytokens()).store)
        assert store() is None

    def test_sizes_of_databases(self, server):
        rows = ask(server, "SELECT table_schema, ROUND(SUM(data_length + index_length) / 1024 / 1024, 3) FROM information_schema.tables GROUP BY table_schema").rows
        assert rows and all(size > 0 for _name, size in rows)

    def test_the_status_of_a_table(self, server):
        reply = ask(server, "SHOW TABLE STATUS FROM mysql LIKE 'user'")
        assert len(reply.columns) == 18 and [row[0] for row in reply.rows] == ["user"]

    @pytest.mark.parametrize("asked, answer", [("2^3", 1), ("6^3", 5), ("(1+2)^1", 2), ("5 ^ ascii('a')", 100), ("1 ^ NULL", None), ("5/2", 2.5)])
    def test_operators_sqlite_has_not(self, server, asked, answer):
        assert ask(server, f"SELECT {asked}").rows == [(answer,)]

    def test_tables_can_be_renamed(self, server):
        ask(server, "create table a (id int primary key auto_increment, t text)", "insert into a (t) values ('x'), ('y')", "rename table a to b",
            "alter table b rename to c", "create database other", "rename table c to other.d")
        assert ask(server, "select * from other.d").rows == [(1, "x"), (2, "y")]
        assert refused(server, "select * from a") == 1146 and refused(server, "rename table users to other.d") == 1050
        ask(server, "insert into other.d (t) values ('z')")
        assert ask(server, "select max(id) from other.d").rows == [(3,)]

    def test_columns_can_be_changed(self, server):
        ask(server, "create table a (id int primary key, t text)", "insert into a values (1, 'x')",
            "alter table a add column n int not null default 7, add note varchar(20) after id, modify t varchar(9), engine=InnoDB",
            "alter table a change t body text, drop column n")
        assert [row[:2] for row in ask(server, "describe a").rows] == [("id", "int"), ("note", "varchar(20)"), ("body", "text")]
        assert ask(server, "select * from a").rows == [(1, None, "x")]
        assert refused(server, "alter table a drop nope") == 1091 and refused(server, "alter table a add id int") == 1060
        assert refused(server, "alter table a drop id, drop note, drop body") == 1090

    def test_a_database_may_have_any_name(self, server):
        ask(server, "create database main", "use main", "create table temp (a int)", "insert into temp values (4)")
        assert ask(server, "select * from main.temp").rows == [(4,)]
        assert "`main`" in str(server.run("show create database main").rows) or "main" in server.databases()
        with pytest.raises(MySQLError) as wrong:
            server.run("select * from nope")
        assert "'main.nope'" in str(wrong.value)
        ask(server, "drop database main")

    def test_counts_are_reported(self, server):
        assert ask(server, "update users set role='user' where id < 4").said.startswith("Query OK, 3 rows affected")
        assert ask(server, "delete from users limit 100").said.startswith("Query OK, 47 rows affected")


def test_unions_and_dates(server):
    assert refused(server, "select 1 union select 1, 2") == 1222
    assert ask(server, "select date_format('2024-03-05 14:07:09', '%Y/%m/%d %H:%i:%s %W %e'), datediff('2024-03-05', '2024-02-28')").rows == [
        ("2024/03/05 14:07:09 Tuesday 5", 6)]
    assert ask(server, "select date_format(null, '%Y'), lpad('7', 3, '0'), elt(2, 'a', 'b')").rows == [(None, "007", "b")]


@pytest.mark.parametrize("sql", ["/*" * 30000, "'\\'" * 20000, "/*!" * 20000, "'" + "''" * 30000, "((((" * 15000, "`" + "a``" * 20000, "select " + "a," * 30000,
                                 "select /*!" + "1" * 60000, "with " + "a (" * 1300, "with " + "a a " * 1000 + "as"])
def test_no_text_takes_long_to_read(server, sql):
    began = time.monotonic()
    with pytest.raises(MySQLError):
        server.run(sql)
    split(sql)
    assert time.monotonic() - began < 1.0


def test_patterns():
    assert [mini_mysql._like("secure_file_priv", p) for p in ("%file%", "secure%", "_ecure%priv", "%", "file%", "secure", "")] == [True] * 4 + [False] * 3
    began = time.monotonic()
    assert not mini_mysql._like("a" * 64, "%a" * 30000 + "b")
    assert time.monotonic() - began < 1


def test_a_like_over_long_text_ends(server):
    began = time.monotonic()
    with contextlib.suppress(MySQLError):
        server.run("select count(*) from invoices a, invoices b where repeat('a', 32000) like '" + "%a" * 90 + "b'")
    assert time.monotonic() - began < 2


def test_statements_are_told_apart_as_the_client_does():
    assert split("select ';'; use x\\G select 1") == ([("select ';'", ";"), (" use x", "\\G")], " select 1", "    -> ")
    assert split("select 'a")[2] == "    '> "
    assert split("select 1 -- ; no\n;")[0] == [("select 1 -- ; no\n", ";")]


class TestThePrograms:
    async def test_what_was_done_is_there_at_the_next_visit(self, ssh):  # noqa: F811
        name = get_honeytokens().db_name
        assert await _do(f"mysql {name} -e \"update users set name='mine' where id=1\"") == ""
        for _ in range(2):
            assert await _do(f"mysql -N {name} -e 'select name from users where id=1'") == "mine\n"

    async def test_the_command_in_the_history_works(self, ssh):  # noqa: F811
        tokens = get_honeytokens()
        shown = await _do(f"mysql -u {tokens.db_user} -p'{tokens.db_password}' {tokens.db_name} -e 'show tables' | head -3")
        assert "Tables_in_" in shown and "customers" in shown and "Using a password on the command line" in shown

    async def test_a_session_at_the_prompt(self):
        screen = await typed("mysql", "show databases;", "select 1", ";", "select 'a", "b';", "\\! id -un", "selec 1;", CTRL_C, "exit", "echo $?")
        assert "Welcome to the MySQL monitor." in screen and "| information_schema |" in screen
        assert "    -> " in screen and "    '> " in screen and "\nroot\n" in screen and "ERROR 1064 (42000)" in screen
        assert "\n0\n" in screen.after("Bye\n")
        assert "show databases;" in [command["command"] for command in screen.record.commands]

    async def test_a_password_asked_for_is_recorded(self):
        screen = await typed("mysql -u admin -p", "hunter2", "echo end")
        assert "Enter password: " in screen and "hunter2" not in screen
        assert "Access denied for user 'admin'@'localhost' (using password: YES)" in screen

    async def test_a_dump_can_be_read_back(self, ssh):  # noqa: F811
        shown = await _do("cd /tmp; mysqldump --all-databases > all.sql; grep -c 'CREATE TABLE' all.sql; mysql -e 'drop database "
                          f"{get_honeytokens().db_name}'; mysql < all.sql; mysql -N -B -e 'select count(*) from {get_honeytokens().db_name}.users'")
        assert shown.split() == ["11", "47"]

    async def test_mysqlshow(self, ssh):  # noqa: F811
        shown = await _do("mysqlshow; mysqlshow mysql; mysqlshow nope; mysqlshow mysql user")
        assert "|     Databases      |" in shown and "| information_schema |" in shown
        assert "Database: mysql\n" in shown and "mysqlshow: Unknown database 'nope'\n" in shown
        assert "Database: mysql  Table: user\n" in shown and "| Privileges " in shown

    async def test_a_stopped_server_does_not_answer(self, ssh):  # noqa: F811
        shown = await _do("systemctl stop mysql; mysql -e 'select 1'; mysqladmin ping; systemctl start mysql; mysqladmin ping")
        assert "ERROR 2002 (HY000): Can't connect to local MySQL server" in shown and shown.startswith("mysqld is alive\n")


@pytest.fixture(autouse=True)
def _nobody_left():
    yield
    shell_states.clear()
