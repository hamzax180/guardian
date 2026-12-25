"""The connection to the website, against a local stand-in."""
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from guardian import config, link
from guardian.config import Config
from guardian.engine import Engine
from guardian.firewall import NullFirewall
from guardian.store import Store


class Site(BaseHTTPRequestHandler):
    calls: list = []
    answer: dict = {}
    status = 200

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        Site.calls.append((self.path, body, self.headers.get("Authorization")))
        data = json.dumps(Site.answer).encode()
        self.send_response(Site.status)
        self.send_header("content-length", str(len(data)))
        if Site.status == 302:
            self.send_header("Location", "https://evil.example/")
        self.end_headers()
        self.wfile.write(data)


class TheLink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Site.calls, Site.answer, Site.status = [], {"commands": [], "wait": 30}, 200
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.link = self.make(site_actions=True)

    def make(self, **more):
        cfg = Config(state_dir=self.folder.name, site_url=self.url, site_token="secret", never_block=["198.51.100.1"], **more)
        return link.Link(cfg, Engine(cfg, Store(cfg.db_path), NullFirewall()))

    def ask(self, *wishes):
        Site.answer = {"wait": 30, "commands": [{"id": n, **w} for n, w in enumerate(wishes, 1)]}
        self.assertEqual(self.link.sync(), 1)  # it reports back right away
        Site.answer = {"wait": 30, "commands": []}
        self.link.sync()
        return [(d["worked"], d["result"]) for d in Site.calls[-1][1]["done"]]

    def blocked(self):
        return {b["key"] for b in self.link.store.active_blocks()}

    def test_block_and_unblock(self):
        self.assertTrue(self.ask({"do": "block", "address": "203.0.113.7"})[0][0])
        self.assertEqual(self.blocked(), {"203.0.113.7"})
        self.link.obeyed.clear()
        self.assertTrue(self.ask({"do": "unblock", "address": "203.0.113.7"})[0][0])
        self.assertEqual(self.blocked(), set())
        self.assertEqual(Site.calls[0][2], "Bearer secret")

    def test_it_only_obeys_four_wishes(self):
        for wish in ({"do": "kill", "pid": 1}, {"do": "quarantine", "path": "/etc/passwd"}, {"do": "shell", "command": "id"}, {"do": None}, {},
                     {"do": "block", "address": "0.0.0.0/0; reboot"}, {"do": "block", "address": "0.0.0.0/0"}, {"do": "block", "address": "10.0.0.0/8"},
                     {"do": "block", "address": "2001:db8::/32"}, {"do": "block", "address": ["x"]}, {"do": "block", "address": 5}, {"do": "block"}):
            self.link.obeyed.clear()
            self.assertFalse(self.ask(wish)[0][0], wish)
        self.assertEqual(self.blocked(), set())

    def test_an_ipv6_network_counts_as_one_address(self):
        self.assertTrue(self.ask({"do": "block", "address": "2001:db8::7"})[0][0])
        self.assertEqual(self.blocked(), {"2001:db8::/64"})
        self.link.obeyed.clear()
        self.assertTrue(self.ask({"do": "unblock", "address": "2001:db8::/64"})[0][0])
        self.assertEqual(self.blocked(), set())

    def test_the_owner_cannot_be_locked_out(self):
        self.assertFalse(self.ask({"do": "block", "address": "198.51.100.1"})[0][0])
        self.assertEqual(self.blocked(), set())

    def test_looking_only(self):
        self.link = self.make(site_actions=False)
        for kind in link.WISHES:
            self.link.obeyed.clear()
            self.assertFalse(self.ask({"do": kind, "address": "203.0.113.7"})[0][0])
        self.assertEqual((self.blocked(), self.link.store.get("lockdown_until", 0)), (set(), 0))

    def test_the_same_wish_twice(self):
        with mock.patch.object(link.responder, "perform", return_value="done") as perform:
            for _ in range(3):
                Site.answer = {"wait": 30, "commands": [{"id": 9, "do": "lockdown"}]}
                self.link.sync()
        self.assertEqual(perform.call_count, 1)

    def test_what_is_sent(self):
        now, add = time.time(), "INSERT INTO incidents(key,ip,title,severity,kinds,count,first,last,blocked,analysis) VALUES(?,?,?,?,?,?,?,?,?,?)"
        with self.link.store.db as db:
            db.execute(add, ("ip:203.0.113.7", "203.0.113.7", "Login with password=hunter2", "high", "[]", 3, now, now, 1, None))
            db.execute(add, ("ip:203.0.113.8", "203.0.113.8", "Small thing", "low", "[]", 1, now, now, 0, None))
        self.link.sync()
        sent = Site.calls[-1][1]["incidents"]
        self.assertEqual([(i["address"], i["count"]) for i in sent], [("203.0.113.7", 3)])
        self.assertNotIn("hunter2", json.dumps(Site.calls))
        self.link.sync()
        self.assertEqual(Site.calls[-1][1]["incidents"], [])  # only what changed
        with self.link.store.db as db:
            db.execute("UPDATE incidents SET analysis=?", (json.dumps({"got_in": "no", "summary": "It was stopped."}),))
        self.link.sync()
        self.assertEqual(Site.calls[-1][1]["incidents"][0]["summary"], "It was stopped.")

    def test_strange_answers(self):
        for answer in ([], {"commands": "x"}, {"commands": [None, 5, {"id": "x"}, {"id": True, "do": "lockdown"}]}, {"wait": "soon"}, {"wait": 10**9}, {"wait": -1}):
            Site.answer = answer
            try:
                self.assertTrue(1 <= self.link.sync() <= 300, answer)
            except link.SiteError:
                self.assertEqual(answer, [])
        self.assertEqual(self.link.store.get("lockdown_until", 0), 0)

    def test_errors_and_redirects(self):
        for status in (302, 401, 402, 500):
            Site.status, Site.answer = status, {"error": "No."}
            with self.assertRaises(link.SiteError) as caught:
                self.link.sync()
            self.assertEqual(caught.exception.status, status)
        self.assertEqual(len(Site.calls), 4)

    def test_the_key_never_travels_unencrypted(self):
        with mock.patch.object(link.socket, "gethostbyname", return_value="93.184.215.14"), mock.patch.object(link.http.client, "HTTPConnection") as connect:
            for site in ("http://guardian.example.com", "ftp://127.0.0.1"):
                with self.assertRaises(link.SiteError):
                    link.join(site, "code", False)
        connect.assert_not_called()

    def test_settings_keep_everything_else(self):
        path, secrets = Path(self.folder.name) / "guardian.toml", Path(self.folder.name) / "secrets.env"
        path.write_text('# mine\nai_model = "x"  # keep\nmode = "block"\n')
        config.set_line("site_url", '"https://guardian.example.com"', path)
        config.set_line("site_actions", "true", path)
        config.set_line("site_actions", "false", path)
        self.assertIn("# mine\n", path.read_text())
        self.assertEqual(path.read_text().count("site_actions"), 1)
        config.write_secrets({"A": "1", "GUARDIAN_SITE_TOKEN": "t", "B": ""}, secrets)
        self.assertEqual(config.read_secrets(secrets), {"A": "1", "GUARDIAN_SITE_TOKEN": "t"})


if __name__ == "__main__":
    unittest.main()
