"""A stand-in for the `teradatasql` driver: no live Teradata system is available to the tests.

`FakeTeradata().module()` is a module object with the driver's surface Strata uses (connect,
connection.cursor/close/cancel/commit/rollback/autocommit, cursor.execute/description/fetchone/
fetchmany/nextset/rowcount/close, and the error classes). It records every connection's
parameters and every request, and answers like a small Teradata system; `handler` overrides the
answer to a request.
"""
from __future__ import annotations

import threading
import types

VERSION = "[Version 20.0.0.75] "


class Error(Exception):
    pass


class InterfaceError(Error):
    pass


class DatabaseError(Error):
    pass


class OperationalError(DatabaseError):
    pass


class ProgrammingError(DatabaseError):
    pass


def db_error(code: int, text: str) -> DatabaseError:
    return DatabaseError(f"{VERSION}[Session 1234] [Teradata Database] [Error {code}] {text}\n"
                         " at gosqldriver/teradatasql.(*teradataConnection).processErrorParcel TeradataConnection.go:1")


class Result:
    def __init__(self, columns=(), rows=(), rowcount=None, more=None):
        self.columns = list(columns)
        self.rows = rows  # a list or an iterator: the fake counts what is read
        self.rowcount = rowcount
        self.more = list(more or [])  # further result sets (a CALL)


class FakeTeradata:
    def __init__(self, user="demo_user", password="Pa55-w0rd!xyz"):
        self.user, self.password = user, password
        self.connects: list[dict] = []
        self.requests: list[tuple] = []
        self.fail_connect: str | None = None
        self.handler = None
        self.rows_read = 0
        self.rollbacks = 0
        self.commits = 0
        self.cancels = 0
        self.autocommit_seen: list[bool] = []
        self.open = 0
        self.lock = threading.Lock()

    # ---- answers --------------------------------------------------------------------------------
    def answer(self, sql: str, params) -> Result:
        if self.handler is not None:
            r = self.handler(sql, params)
            if r is not None:
                return r
        s = " ".join(sql.split()).upper()
        if "NOPE" in s:
            raise db_error(3706, "Syntax error: expected something between 'SELECT' and 'nope'.")
        if s == "SELECT 1":
            return Result([("1", int)], [(1,)])
        if s.startswith("SELECT * FROM DBC.DBCINFOV"):
            return Result([("InfoKey", str), ("InfoData", str)],
                          [("VERSION", "20.00.24.31"), ("LANGUAGE SUPPORT MODE", "Standard"), ("RELEASE", "20.00.24.31")])
        if s.startswith("EXPLAIN"):
            return Result([("Explanation", str)], [("  1) First, we lock DBC.TVM for access.",),
                                                     ("  2) Next, we do an all-AMPs RETRIEVE step.",)])
        if "FROM DBC.DATABASESV" in s:
            return Result([("DatabaseName", str), ("CommentString", str)], [("DBC", None), ("demo_user", "mine")])
        if "FROM DBC.TABLESV" in s:
            return Result([("TableName", str), ("TableKind", str), ("CommentString", str)], [("sales", "T", None)])
        if "FROM DBC.COLUMNSV" in s:
            return Result([("ColumnName", str), ("ColumnType", str)], [("id", "I"), ("amount", "D")])
        if s.startswith(("INSERT", "INS ", "UPDATE", "DELETE", "CREATE", "DROP")):
            return Result(rowcount=1)
        return Result([("x", int)], [(1,)])

    # ---- the module ----------------------------------------------------------------------------
    def module(self) -> types.ModuleType:
        fake = self

        class Cursor:
            def __init__(self, conn):
                self.conn, self.result, self.description, self.rowcount = conn, None, None, -1
                self._it = iter(())

            def _load(self, r: Result):
                self.result = r
                self.description = [(c[0], c[1], None, None, None, None, None) for c in r.columns] or None
                self._it = iter(r.rows)
                self.rowcount = r.rowcount if r.rowcount is not None else (len(r.rows) if isinstance(r.rows, list) else -1)

            def execute(self, sql, params=None):
                fake.requests.append((sql, params, self.conn.autocommit))
                self._load(fake.answer(sql, params))

            def _next(self):
                try:
                    row = next(self._it)
                except StopIteration:
                    return None
                fake.rows_read += 1
                return row

            def fetchone(self):
                return self._next()

            def fetchmany(self, n=1):
                out = []
                for _ in range(n):
                    row = self._next()
                    if row is None:
                        break
                    out.append(row)
                return out

            def fetchall(self):
                return self.fetchmany(10 ** 9)

            def nextset(self):
                if self.result and self.result.more:
                    nxt = self.result.more.pop(0)
                    more = self.result.more
                    self._load(nxt)
                    self.result.more = more
                    return True
                return None

            def close(self):
                pass

        class Connection:
            def __init__(self):
                self.autocommit = True
                with fake.lock:
                    fake.open += 1

            def cursor(self):
                fake.autocommit_seen.append(self.autocommit)
                return Cursor(self)

            def cancel(self):
                fake.cancels += 1

            def commit(self):
                fake.commits += 1

            def rollback(self):
                fake.rollbacks += 1

            def close(self):
                with fake.lock:
                    fake.open -= 1

        def connect(sConnectParams=None, **kw):
            fake.connects.append(dict(kw))
            if fake.fail_connect:
                raise OperationalError(fake.fail_connect.format(**kw))
            if kw.get("user") != fake.user or kw.get("password") != fake.password:
                raise OperationalError(f"{VERSION}[Session 0] [Teradata Database] [Error 8017] The UserId, Password or "
                                       "Account is invalid.\n at gosqldriver/teradatasql.(*teradataConnection).logon")
            return Connection()

        m = types.ModuleType("teradatasql")
        m.connect, m.Error, m.DatabaseError, m.OperationalError = connect, Error, DatabaseError, OperationalError
        m.InterfaceError, m.ProgrammingError = InterfaceError, ProgrammingError
        m.__version__ = "20.0.0.75-fake"
        return m
