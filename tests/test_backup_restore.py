"""portmon: the backup file, and restoring one here or on another server.

A restore brings what belongs to the service (groups, ports, their traffic) and leaves what belongs to the machine
(resource samples, the interface's own totals, the counters' last readings). Runs anywhere with python3: nft is
replaced by a stand-in that remembers the table it was given and answers with counter values the test sets.
Usage: python tools/portmon/tests/test_backup_restore.py   (PORTMON_SRC=<file> for another copy)
"""
import http.client
import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get("PORTMON_SRC", os.path.join(HERE, "..", "portmon.py"))


def load():
    spec = importlib.util.spec_from_file_location("portmon_under_test", SRC)
    pm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pm)
    return pm


class FakeNft:
    """build_table's `nft -f -` and read_counters' `nft -j list counters` without nftables."""

    def __init__(self):
        self.tables, self.counters, self.fail_build = [], {}, False

    def __call__(self, args, stdin=None):
        if args[:2] == ["-f", "-"]:
            if self.fail_build:
                raise RuntimeError("nft: Operation not permitted")
            self.tables.append(stdin)
            return ""
        if args[:3] == ["-j", "list", "counters"]:
            return json.dumps({"nftables": [{"counter": {"table": "portmon", "name": k, "bytes": v}}
                                            for k, v in self.counters.items()]})
        raise AssertionError(f"unexpected nft call {args}")

    def ports_in_last_table(self):
        return sorted({int(w[3:]) for w in self.tables[-1].split() if w.startswith("rx_") and w[3:].isdigit()})


class Server:
    """One portmon instance: its own module, config and database in its own folder."""

    def __init__(self, name):
        self.pm = load()
        self.dir = tempfile.mkdtemp(prefix=f"pm-{name}-")
        self.nft = FakeNft()
        self.pm.nft = self.nft
        self.pm.CFG.clear()
        self.pm.CFG.update(self.pm.DEFAULTS, db=os.path.join(self.dir, "portmon.db"), secret="s" * 64)
        self.pm.init_db()

    def q(self, sql, *a):
        with self.pm.db() as c:
            return [tuple(r) for r in c.execute(sql, a)]

    def files(self):
        return sorted(os.listdir(self.dir))


def fill_source(s):
    """Two groups, three ports (one in both groups), traffic by day and hour, and machine data of its own."""
    with s.pm.db() as c:
        c.execute("INSERT INTO groups (id, name, color, sort) VALUES (1, 'آلمان', '#4f8cff', 1), (2, 'ترکیه', '#f5a524', 2)")
        c.executemany("INSERT INTO ports (port, label, added_at) VALUES (?, ?, 0)",
                      [(200, 'تانل اصلی', ), (601, 'دوم', ), (2093, 'ترکیه', )])
        c.executemany("INSERT INTO port_groups (port, group_id) VALUES (?, ?)", [(200, 1), (601, 1), (601, 2), (2093, 2)])
        c.executemany("INSERT INTO usage_day (day, port, rx, tx) VALUES (?, ?, ?, ?)",
                      [("2026-10-01", 200, 10, 1000), ("2026-11-15", 601, 20, 2000), ("2026-12-01", 2093, 30, 3000)])
        c.executemany("INSERT INTO usage_hour (hour, port, rx, tx) VALUES (?, ?, ?, ?)",
                      [("2026-12-01 10", 2093, 30, 3000)])
        c.execute("INSERT INTO usage_min (ts, port, rx, tx) VALUES (?, 200, 1, 2)", (int(time.time()) // 60 * 60,))
        c.execute("INSERT INTO ignored_ports (port, at) VALUES (9090, 0)")
        c.execute("INSERT INTO sys_min (ts, cpu) VALUES (1, 99.0)")
        c.execute("INSERT INTO nic_day (day, rx, tx, secs) VALUES ('2026-12-01', 777, 0, 3600)")
        c.execute("INSERT INTO state (port, rx_last, tx_last) VALUES (200, 123456, 654321)")


def fill_target(s):
    """What a new server has before the restore: ports added by hand, a few days of its own counts, its machine data."""
    with s.pm.db() as c:
        c.execute("INSERT INTO groups (id, name, color, sort) VALUES (1, 'دستی', '#3ccf91', 1)")
        c.execute("INSERT INTO ports (port, label, added_at) VALUES (200, 'دستی', 0), (8443, 'فقط اینجا', 0)")
        c.execute("INSERT INTO port_groups (port, group_id) VALUES (200, 1)")
        c.execute("INSERT INTO usage_day (day, port, rx, tx) VALUES ('2026-12-07', 200, 5, 50)")
        c.execute("INSERT INTO sys_min (ts, cpu) VALUES (2, 7.0)")
        c.execute("INSERT INTO nic_day (day, rx, tx, secs) VALUES ('2026-12-07', 4242, 0, 3600)")
        c.execute("INSERT INTO nic_state (id, boot, iface, rx, tx, ts) VALUES (1, 'b', 'eth0', 1, 1, 1)")


class Base(unittest.TestCase):
    def setUp(self):
        self.made = []

    def tearDown(self):
        for s in self.made:
            shutil.rmtree(s.dir, ignore_errors=True)

    def server(self, name):
        s = Server(name)
        self.made.append(s)
        return s

    def backup_of(self, s):
        """A backup file of `s`, as /api/backup makes it, copied out of its folder."""
        path = s.pm.snapshot(s.pm.scratch_file(".backup-"))
        out = os.path.join(tempfile.mkdtemp(prefix="pm-file-"), "backup.db")
        shutil.move(path, out)
        self.addCleanup(shutil.rmtree, os.path.dirname(out), True)
        return out


class BackupFile(Base):
    def test_one_file_that_stands_alone_with_everything_in_it(self):
        src = self.server("src")
        fill_source(src)
        path = self.backup_of(src)
        with open(path, "rb") as f:
            head = f.read(20)
        self.assertEqual(head[:16], b"SQLite format 3\x00")
        self.assertEqual(head[18:20], b"\x01\x01", "rollback journal, not WAL: no -wal file is needed beside it")
        c = sqlite3.connect(path)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM ports").fetchone()[0], 3)
        self.assertEqual(c.execute("SELECT SUM(tx) FROM usage_day").fetchone()[0], 6000)
        c.close()
        self.assertFalse([f for f in src.files() if f.startswith(".backup-")], "the scratch copy is left behind")

    def test_download_name_is_safe_whatever_the_host_is_called(self):
        pm = self.server("n").pm
        self.addCleanup(setattr, pm.socket, "gethostname", pm.socket.gethostname)   # the process's own socket module
        pm.socket.gethostname = lambda: 'my box/"x"'
        name = pm.backup_name()
        self.assertRegex(name, r"^portmon-my-box-x-\d{8}-\d{4}\.db$")
        pm.socket.gethostname = lambda: "///"
        self.assertRegex(pm.backup_name(), r"^portmon-server-\d{8}-\d{4}\.db$")


class Restore(Base):
    def restored(self):
        src, dst = self.server("src"), self.server("dst")
        fill_source(src)
        fill_target(dst)
        dst.nft.counters = {"rx_200": 900, "tx_200": 9000, "rx_8443": 1, "tx_8443": 2}
        res = dst.pm.restore(self.backup_of(src))
        return src, dst, res

    def test_service_data_comes_from_the_file(self):
        _, dst, res = self.restored()
        self.assertEqual(dst.q("SELECT port, label FROM ports ORDER BY port"), [(200, "تانل اصلی"), (601, "دوم"), (2093, "ترکیه")])
        self.assertEqual(dst.q("SELECT id, name FROM groups ORDER BY id"), [(1, "آلمان"), (2, "ترکیه")])
        self.assertEqual(dst.q("SELECT port, group_id FROM port_groups ORDER BY port, group_id"),
                         [(200, 1), (601, 1), (601, 2), (2093, 2)])
        self.assertEqual(dst.q("SELECT day, port, tx FROM usage_day ORDER BY day"),
                         [("2026-10-01", 200, 1000), ("2026-11-15", 601, 2000), ("2026-12-01", 2093, 3000)])
        self.assertEqual(dst.q("SELECT hour, port FROM usage_hour"), [("2026-12-01 10", 2093)])
        self.assertEqual(len(dst.q("SELECT * FROM usage_min")), 1)
        self.assertEqual(dst.q("SELECT port FROM ignored_ports"), [(9090,)])
        self.assertEqual((res["ports"], res["groups"], res["first_day"], res["last_day"]), (3, 2, "2026-10-01", "2026-12-01"))

    def test_machine_data_stays_this_servers(self):
        _, dst, _ = self.restored()
        self.assertEqual(dst.q("SELECT ts, cpu FROM sys_min"), [(2, 7.0)])
        self.assertEqual(dst.q("SELECT day, rx FROM nic_day"), [("2026-12-07", 4242)])
        self.assertEqual(dst.q("SELECT boot, iface FROM nic_state"), [("b", "eth0")])

    def test_counting_starts_again_on_the_restored_ports(self):
        _, dst, _ = self.restored()
        self.assertEqual(dst.nft.ports_in_last_table(), [200, 601, 2093])
        self.assertEqual(dst.q("SELECT port, rx_last, tx_last FROM state ORDER BY port"),
                         [(200, 0, 0), (601, 0, 0), (2093, 0, 0)], "the source's readings mean nothing here")

    def test_what_it_replaced_is_kept_beside_it(self):
        _, dst, res = self.restored()
        self.assertTrue(os.path.basename(res["kept"]).startswith("before-restore-"))
        self.assertEqual(os.path.dirname(res["kept"]), dst.dir)
        c = sqlite3.connect(res["kept"])
        self.assertEqual(c.execute("SELECT port FROM ports ORDER BY port").fetchall(), [(200,), (8443,)])
        self.assertEqual(c.execute("SELECT tx FROM usage_day").fetchall(), [(50,)])
        c.close()
        self.assertFalse([f for f in dst.files() if f.startswith((".restore-", ".backup-"))])

    def test_restore_does_not_take_the_old_tables_counts_when_nft_cannot_remake_it(self):
        src, dst = self.server("src"), self.server("dst")
        fill_source(src)
        fill_target(dst)
        dst.nft.counters = {"rx_200": 900, "tx_200": 9000, "rx_8443": 1, "tx_8443": 2}
        dst.nft.fail_build = True
        dst.pm.restore(self.backup_of(src))
        self.assertEqual(dst.q("SELECT port, rx_last, tx_last FROM state"), [(200, 900, 9000)])
        dst.nft.fail_build = False
        dst.nft.counters.update(rx_200=1000, tx_200=9500)      # the old table, still in place, counts on
        dst.pm.sample()
        self.assertEqual(dst.q("SELECT SUM(rx), SUM(tx) FROM usage_min WHERE port = 200"), [(1 + 100, 2 + 500)],
                         "only what came after the restore is added to the restored minutes")
        self.assertEqual(dst.nft.ports_in_last_table(), [200, 601, 2093], "the next sample remakes the table")

    def test_a_file_from_the_first_version_keeps_its_groups(self):
        """1.x kept one group per port in ports.group_id and had no port_groups or ignored_ports table."""
        old = os.path.join(tempfile.mkdtemp(prefix="pm-v1-"), "v1.db")
        self.addCleanup(shutil.rmtree, os.path.dirname(old), True)
        c = sqlite3.connect(old)
        c.executescript("""
            CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, color TEXT, sort INTEGER DEFAULT 0);
            CREATE TABLE ports (port INTEGER PRIMARY KEY, label TEXT DEFAULT '', group_id INTEGER, added_at INTEGER);
            CREATE TABLE usage_day (day TEXT, port INTEGER, rx INTEGER, tx INTEGER, PRIMARY KEY (day, port));
            INSERT INTO groups VALUES (5, 'قدیمی', '#fff', 1);
            INSERT INTO ports VALUES (443, 'وب', 5, 0), (80, '', NULL, 0);
            INSERT INTO usage_day VALUES ('2026-01-02', 443, 1, 2);
        """)
        c.commit()
        c.close()
        dst = self.server("dst")
        fill_target(dst)
        dst.pm.restore(old)
        self.assertEqual(dst.q("SELECT port, group_id FROM port_groups"), [(443, 5)])
        self.assertEqual(dst.q("SELECT port FROM ports ORDER BY port"), [(80,), (443,)])
        self.assertEqual(dst.q("SELECT * FROM ignored_ports"), [])

    def test_rows_outside_the_port_range_are_left_out(self):
        src, dst = self.server("src"), self.server("dst")
        fill_source(src)
        with src.pm.db() as c:
            c.execute("INSERT INTO ports (port, label) VALUES (0, 'x'), (70000, 'y')")
            c.execute("INSERT INTO usage_day (day, port, rx, tx) VALUES ('2026-12-01', 70000, 1, 1)")
        dst.pm.restore(self.backup_of(src))
        self.assertEqual(dst.q("SELECT port FROM ports ORDER BY port"), [(200,), (601,), (2093,)])
        self.assertEqual(dst.q("SELECT COUNT(*) FROM usage_day"), [(3,)])

    def test_memberships_of_a_missing_port_or_group_are_left_out(self):
        src, dst = self.server("src"), self.server("dst")
        fill_source(src)
        with src.pm.db() as c:
            c.execute("INSERT INTO port_groups (port, group_id) VALUES (5555, 1), (200, 99)")
        dst.pm.restore(self.backup_of(src))
        self.assertEqual(dst.q("SELECT port, group_id FROM port_groups ORDER BY port, group_id"),
                         [(200, 1), (601, 1), (601, 2), (2093, 2)])


class Refused(Base):
    def assertUntouched(self, dst):
        self.assertEqual(dst.q("SELECT port FROM ports ORDER BY port"), [(200,), (8443,)])
        self.assertEqual(dst.q("SELECT tx FROM usage_day"), [(50,)])
        self.assertFalse([f for f in dst.files() if f.startswith("before-restore-")], "a copy of nothing changed")

    def refused(self, path, words):
        dst = self.server("dst")
        fill_target(dst)
        with self.assertRaises(ValueError) as e:
            dst.pm.restore(path)
        self.assertIn(words, str(e.exception))
        self.assertUntouched(dst)
        return dst

    def file(self, data):
        p = os.path.join(tempfile.mkdtemp(prefix="pm-bad-"), "f.db")
        self.addCleanup(shutil.rmtree, os.path.dirname(p), True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_not_a_database(self):
        self.refused(self.file(b"PK\x03\x04 a zip, not a database" * 40), "portmon نیست")

    def test_a_database_that_is_not_portmon(self):
        p = self.file(b"")
        c = sqlite3.connect(p)
        c.execute("CREATE TABLE users (id INTEGER, name TEXT)")
        c.commit()
        c.close()
        self.refused(p, "portmon نیست")

    def test_a_truncated_file(self):
        src = self.server("src")
        fill_source(src)
        with open(self.backup_of(src), "rb") as f:
            data = f.read()
        self.refused(self.file(data[: len(data) // 2]), "خراب")

    def test_a_damaged_page_inside_a_whole_file(self):
        """The schema reads fine and only the traffic's pages are hurt: the check finds it before anything is copied."""
        src = self.server("src")
        fill_source(src)
        with src.pm.db() as c:   # enough days for usage_day to fill pages of its own at the end of the file
            c.executemany("INSERT INTO usage_day (day, port, rx, tx) VALUES (?, 601, 1, 1)",
                          [(f"2020-{m:02d}-{d:02d}",) for m in range(1, 13) for d in range(1, 29)])
        with open(self.backup_of(src), "rb") as f:
            data = bytearray(f.read())
        size = int.from_bytes(data[16:18], "big")
        pages = len(data) // size
        hurt = pages - 2
        data[hurt * size:(hurt + 1) * size] = b"\xff" * size
        self.refused(self.file(bytes(data)), "خراب")

    def test_one_at_a_time(self):
        src = self.server("src")
        fill_source(src)
        path = self.backup_of(src)
        dst = self.server("dst")
        fill_target(dst)
        dst.pm.RESTORE_LOCK.acquire()
        try:
            with self.assertRaises(ValueError) as e:
                dst.pm.restore(path)
            self.assertIn("در جریان", str(e.exception))
        finally:
            dst.pm.RESTORE_LOCK.release()
        self.assertUntouched(dst)

    def test_a_file_the_copy_fails_on_changes_nothing(self):
        """Two groups of one name: the copy stops halfway, and all of it is rolled back."""
        p = self.file(b"")
        c = sqlite3.connect(p)
        c.executescript("""
            CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT, color TEXT, sort INTEGER);
            CREATE TABLE ports (port INTEGER PRIMARY KEY, label TEXT, group_id INTEGER, added_at INTEGER);
            CREATE TABLE usage_day (day TEXT, port INTEGER, rx INTEGER, tx INTEGER);
            INSERT INTO groups VALUES (1, 'دو بار', '', 1), (2, 'دو بار', '', 2);
            INSERT INTO ports VALUES (1, '', NULL, 0);
        """)
        c.commit()
        c.close()
        dst = self.server("dst")
        fill_target(dst)
        with self.assertRaises(sqlite3.IntegrityError):
            dst.pm.restore(p)
        self.assertUntouched(dst)
        self.assertFalse(dst.pm.RESTORE_LOCK.locked())


class OverHttp(Base):
    """The two endpoints through a real server: download from one, upload to another."""

    def start(self, s):
        srv = s.pm.Server(("127.0.0.1", 0), s.pm.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def call(self, port, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def test_download_then_restore_elsewhere(self):
        src, dst = self.server("src"), self.server("dst")
        fill_source(src)
        fill_target(dst)
        a, b = self.start(src), self.start(dst)
        login_a = {"Cookie": "pm=" + src.pm.make_session()}
        login_b = {"Cookie": "pm=" + dst.pm.make_session(), "X-PM": "1", "Content-Type": "application/octet-stream"}

        self.assertEqual(self.call(a, "GET", "/api/backup")[0], 401)
        code, head, data = self.call(a, "GET", "/api/backup", headers=login_a)
        self.assertEqual(code, 200)
        self.assertRegex(head["Content-Disposition"], r'^attachment; filename="portmon-[A-Za-z0-9._-]+-\d{8}-\d{4}\.db"$')
        self.assertEqual(int(head["Content-Length"]), len(data))
        self.assertTrue(data.startswith(b"SQLite format 3\x00"))
        left = lambda: [f for f in src.files() if f.startswith(".backup-")]
        for _ in range(50):   # the server removes it after the last byte, a moment after the client has it
            if not left():
                break
            time.sleep(0.05)
        self.assertFalse(left(), "the copy it sent is left behind")

        no_csrf = dict(login_b)
        del no_csrf["X-PM"]
        # refused before the body is read; a short one, since a long unread body makes Windows reset the connection
        self.assertEqual(self.call(b, "POST", "/api/restore", data[:200], no_csrf)[0], 401)
        self.assertEqual(self.call(b, "POST", "/api/restore", b"nonsense" * 100, login_b)[0], 400)
        self.assertEqual(dst.q("SELECT port FROM ports ORDER BY port"), [(200,), (8443,)])

        code, _, body = self.call(b, "POST", "/api/restore", data, login_b)
        self.assertEqual(code, 200, body)
        res = json.loads(body)
        self.assertEqual((res["ports"], res["groups"]), (3, 2))
        self.assertEqual(dst.q("SELECT port FROM ports ORDER BY port"), [(200,), (601,), (2093,)])
        self.assertFalse([f for f in dst.files() if f.startswith((".restore-", ".backup-"))])

        code, _, body = self.call(b, "GET", "/api/config", headers=login_b)
        self.assertEqual([p["port"] for p in json.loads(body)["ports"]], [200, 601, 2093])

    def test_too_big_or_empty_is_refused_unread(self):
        dst = self.server("dst")
        fill_target(dst)
        b = self.start(dst)
        dst.pm.BACKUP_MAX = 1000
        h = {"Cookie": "pm=" + dst.pm.make_session(), "X-PM": "1"}
        self.assertEqual(self.call(b, "POST", "/api/restore", b"x" * 1001, h)[0], 413)
        self.assertEqual(self.call(b, "POST", "/api/restore", b"", h)[0], 400)
        self.assertEqual(dst.q("SELECT port FROM ports ORDER BY port"), [(200,), (8443,)])


class Page(unittest.TestCase):
    def test_settings_offer_both(self):
        html = load().APP_HTML
        for needle in ('id="bk_get"', 'id="bk_file"', "fetch('/api/backup'", "x.open('POST','/api/restore')",
                       "x.setRequestHeader('X-PM','1')"):
            self.assertIn(needle, html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
