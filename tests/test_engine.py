import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from guardian import config, content, hostwatch, parsers, responder
from guardian.config import Config
from guardian.engine import Engine
from guardian.events import Event, redact
from guardian.firewall import NullFirewall
from guardian.sources import Tail
from guardian.store import Store


def engine(**settings):
    return Engine(Config(**settings), Store(":memory:"), NullFirewall(), own=[])


def hit(ip="198.51.100.7", score=100, **kw):
    return Event("web", kw.pop("kind", "sqli"), "SQL injection", kw.pop("severity", "medium"), score, ip, **kw)


class Blocking(unittest.TestCase):
    def test_strong_attack_blocks_at_once_and_gets_longer(self):
        e = engine()
        for expected in (3600, 21600, 86400, 604800, 604800):
            e.process(hit())
            self.assertEqual(e.firewall.blocked["198.51.100.7"], expected)
            e.store.run("UPDATE blocks SET expires=0")  # let it run out

    def test_weak_signals_add_up_and_fade(self):
        e = engine()
        now = time.time()
        for n in range(4):
            e.process(hit(score=20, ts=now - 1800 + n * 600))
        self.assertEqual(e.firewall.blocked, {})
        for n in range(6):
            e.process(hit(score=20, ts=now))
        self.assertIn("198.51.100.7", e.firewall.blocked)

    def test_safe_addresses_are_never_blocked(self):
        e = engine(never_block=["198.51.100.0/24"])
        for ip in ("198.51.100.7", "127.0.0.1", "10.1.2.3", "192.168.1.5", "172.17.0.1", "::1", "fe80::1"):
            e.process(hit(ip))
            self.assertFalse(e.block(ip, "by hand", "owner"))
        self.assertEqual(e.firewall.blocked, {})

    def test_auto_block_can_be_turned_off(self):
        e = engine(auto_block=False)
        self.assertIsNotNone(e.process(hit()))
        self.assertEqual(e.firewall.blocked, {})

    def test_ipv6_blocks_the_whole_64(self):
        e = engine()
        for n in range(1, 4):
            e.process(hit(f"2001:db8:1:2::{n}", score=40))
        self.assertEqual(list(e.firewall.blocked), ["2001:db8:1:2::/64"])

    def test_unblock_forgets_the_score(self):
        e = engine()
        e.process(hit())
        e.unblock("198.51.100.7")
        e.process(hit(score=20))
        self.assertEqual(e.firewall.blocked, {})

    def test_unblock_from_another_process(self):
        e = engine()
        e.process(hit(ts=time.time() - 5))
        Engine(e.cfg, e.store, e.firewall, own=[]).unblock("198.51.100.7")
        e.process(hit(score=20))
        self.assertEqual(e.firewall.blocked, {})

    def test_old_log_lines_do_not_block(self):
        e = engine()
        e.process(hit(ts=time.time() - 7200))
        self.assertEqual(e.firewall.blocked, {})

    def test_blocks_survive_a_restart(self):
        e = engine()
        e.process(hit())
        again = Engine(e.cfg, e.store, NullFirewall(), own=[])
        again.start()
        self.assertIn("198.51.100.7", again.firewall.blocked)


class Incidents(unittest.TestCase):
    def test_one_attack_is_one_incident(self):
        e = engine()
        ids = {e.process(hit(score=10)) for _ in range(500)}
        self.assertEqual(len(ids), 1)
        self.assertEqual(e.store.row("SELECT count FROM incidents")["count"], 500)
        self.assertEqual(e.store.row("SELECT COUNT(*) n FROM events")["n"], 100)

    def test_reported_again_only_when_it_gets_worse(self):
        e = engine()
        i = e.process(hit())
        due = lambda: e.store.row("SELECT due FROM incidents WHERE id=?", i)["due"]
        self.assertIsNotNone(due())
        e.store.run("UPDATE incidents SET due=NULL")
        e.process(hit())
        self.assertIsNone(due())
        e.process(hit(severity="critical"))
        self.assertIsNotNone(due())

    def test_break_in_after_guessing(self):
        e = engine(auto_block=False)
        for _ in range(6):
            for event in parsers.parse_sshd("Failed password for root from 198.51.100.7 port 4022 ssh2"):
                e.process(event)
        [login] = parsers.parse_sshd("Accepted password for root from 198.51.100.7 port 4022 ssh2")
        i = e.process(login)
        row = e.store.row("SELECT * FROM incidents WHERE id=?", i)
        self.assertEqual(row["severity"], "critical")
        self.assertIn("succeeded after 6 failed", row["title"])

    def test_known_login_is_reported_once(self):
        e = engine()
        login = "Accepted publickey for sam from 198.51.100.9 port 4022 ssh2: ED25519 SHA256:abc"
        self.assertIsNotNone(e.process(parsers.parse_sshd(login)[0]))
        self.assertIsNone(e.process(parsers.parse_sshd(login)[0]))


class Parsers(unittest.TestCase):
    def test_ssh_username_cannot_frame_someone(self):
        for text in ("Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 198.51.100.7 port 4022 ssh2",
                     "Invalid user a from 8.8.8.8 port 1 from 198.51.100.7 port 4022"):
            [event] = parsers.parse_sshd(text)
            self.assertEqual(event.ip, "198.51.100.7")
        self.assertEqual(parsers.parse_sshd("Invalid user Accepted password for root from 8.8.8.8 port 1 ssh2 from x"), [])

    def test_modsec_nginx(self):
        record = {"transaction": {"client_ip": "198.51.100.7", "request": {"method": "POST", "uri": "/login", "headers": {"User-Agent": "x"}},
                  "response": {"http_code": 403}, "messages": [
                      {"message": "SQL Injection Attack Detected via libinjection", "details": {
                          "ruleId": "942100", "data": "found within ARGS:user: admin' UNION SELECT", "tags": ["attack-sqli"]}},
                      {"message": "Inbound Anomaly Score Exceeded", "details": {"ruleId": "949110", "tags": ["attack-generic"]}}]}}
        [event] = parsers.parse_modsec(json.dumps(record))
        self.assertEqual((event.kind, event.score, event.detail["waf_blocked"]), ("sqli", 40, True))

    def test_modsec_apache(self):
        text = ('Warning. detected SQLi [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] '
                '[data "Matched Data: s&1c found within ARGS:id: 1\' OR 1=1"] [tag "attack-sqli"]')
        record = {"transaction": {"remote_address": "198.51.100.7"}, "request": {"request_line": "GET / HTTP/1.1", "headers": {}},
                  "audit_data": {"messages": [text, 'Access denied with code 403 (phase 2). [id "949110"]']}}
        [event] = parsers.parse_modsec(json.dumps(record))
        self.assertEqual((event.kind, event.detail["waf_blocked"]), ("sqli", True))

    def _suricata(self, **changes):
        record = {"timestamp": "2026-12-24T19:15:51.180155+0000", "event_type": "alert", "src_ip": "198.51.100.7", "src_port": 1,
                  "dest_ip": "203.0.113.1", "dest_port": 80, "proto": "TCP", "direction": "to_server",
                  "alert": {"signature_id": 1, "signature": "ET EXPLOIT x", "severity": 1},
                  "flow": {"pkts_toserver": 4, "pkts_toclient": 3}, **changes}
        text = json.dumps(record).replace('"event_type": "alert"', '"event_type":"alert"')
        return parsers.parse_suricata(text, lambda ip: ip == "203.0.113.1")[0]

    def test_suricata(self):
        self.assertEqual(self._suricata().score, 60)
        self.assertEqual(self._suricata(proto="UDP").score, 0)  # the sender may be forged
        self.assertEqual(self._suricata(flow={"pkts_toserver": 1, "pkts_toclient": 0}).score, 0)
        out = self._suricata(src_ip="203.0.113.1", dest_ip="198.51.100.7")
        self.assertEqual((out.kind, out.severity, out.ip), ("outbound", "critical", None))

    def test_falco(self):
        record = {"rule": "Read sensitive file untrusted", "priority": "Warning", "tags": ["T1555"],
                  "output_fields": {"proc.cmdline": "cat /etc/shadow", "proc.name": "cat", "fd.name": "/etc/shadow", "container.name": None}}
        [event] = parsers.parse_falco(json.dumps(record))
        self.assertEqual((event.severity, event.ip, event.detail["file"]), ("high", None, "/etc/shadow"))
        self.assertEqual(parsers.parse_falco(json.dumps({**record, "priority": "Informational"})), [])

    def test_crowdsec(self):
        alerts = [{"id": n, "scenario": "crowdsecurity/ssh-bf", "remediation": True, "source": {"ip": "198.51.100.7"}} for n in (3, 2, 1)]
        events, newest = parsers.parse_crowdsec(alerts, 1)
        self.assertEqual((len(events), newest), (2, 3))

    def test_broken_input_is_harmless(self):
        for junk in ("", "{", "null", "[]", '{"transaction":1}', '{"event_type":"alert"}', '{"rule":1,"priority":2}', "\x00" * 50, '{"MESSAGE":[1]}'):
            for parse in (parsers.parse_modsec, parsers.parse_suricata, parsers.parse_falco, parsers.parse_journal):
                self.assertEqual(parse(junk), [], (parse.__name__, junk))

    def test_redaction(self):
        text = redact("/reset?token=abc123&password=hunter2&page=2 Authorization: Bearer abcdefghijk jo@example.com sk-ant-REDACTED")
        for secret in ("abc123", "hunter2", "abcdefghijk", "jo@example", "abcdefghijklmnop"):
            self.assertNotIn(secret, text)
        self.assertIn("page=2", text)


class Files(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.store = Store(":memory:")
        self.events = []

    def test_tail_follows_rotation_and_restart(self):
        path = self.dir / "a.log"
        path.write_text("old\n")
        seen = []
        parse = lambda text: seen.append(text) or []
        tail = Tail(str(path), parse, self.store, from_start=False)
        with path.open("a") as f:
            f.write("one\ntw")
        tail.read()
        with path.open("a") as f:
            f.write("o\n")
        tail.read()
        self.assertEqual(seen, ["one", "two"])
        path.rename(self.dir / "a.log.1")
        path.write_text("three\n")
        for _ in range(3):
            tail.read()
        with path.open("a") as f:
            f.write("four\n")
        again = Tail(str(path), parse, self.store, from_start=False)  # Guardian was down for "four"
        again.read()
        path.write_text("x\n")  # copytruncate
        for _ in range(3):
            again.read()
        self.assertEqual(seen, ["one", "two", "three", "four", "x"])

    def test_web_shell_found_once_and_quarantined(self):
        good, bad = self.dir / "index.php", self.dir / "x.php"
        good.write_text("<?php echo htmlspecialchars($_GET['q']); system('uptime'); $a = base64_decode($row); ?>")
        bad.write_text("<?php @eval($_POST['c']); ?>")
        cfg = Config(web_roots=[str(self.dir)], state_dir=str(self.dir / "state"))
        hostwatch.check_web_files(cfg, self.store, self.events.append)
        hostwatch.check_web_files(cfg, self.store, self.events.append)
        self.assertEqual([e.detail["path"] for e in self.events], [str(bad)])
        e = Engine(cfg, self.store, NullFirewall(), own=[])
        self.assertIn("Moved", responder.perform(self.events[0].action, e))
        self.assertFalse(bad.exists())
        self.assertEqual(len(list(cfg.quarantine_dir.glob("*.json"))), 1)

    def test_quarantine_refuses_a_swapped_file(self):
        bad, other = self.dir / "x.php", self.dir / "keep"
        bad.write_text("x")
        other.write_text("precious")
        action = responder.file_identity(str(bad))
        os.rename(other, bad)
        e = Engine(Config(state_dir=str(self.dir / "state")), self.store, NullFirewall(), own=[])
        self.assertIn("has changed", responder.perform(action, e))
        self.assertEqual(bad.read_text(), "precious")
        bad.unlink()
        bad.symlink_to("/etc/passwd")
        self.assertIsNone(responder.file_identity(str(bad)))
        with self.assertRaises(OSError):
            responder.perform(action, e)

    def test_shell_variants(self):
        for code in ("<?php eval(base64_decode('aaaa'));", "<?php $_GET['a']($_GET['b']);", "<?=system($_REQUEST[0])?>",
                     "<?php assert(@$_COOKIE['z']);", "<?php passthru(stripslashes($_GET['x']));",
                     '<% Runtime.getRuntime().exec(request.getParameter("c")); %>'):
            self.assertTrue(content.WEB_SHELL.search(code.encode()), code)

    def test_changed_files_are_reported(self):
        watched = self.dir / "sshd_config"
        watched.write_text("a")
        cfg = Config(watch_files=[str(self.dir / "*")])
        hostwatch.check_files(cfg, self.store, self.events.append)
        self.assertEqual(self.events, [])
        watched.write_text("b")
        (self.dir / "authorized_keys").write_text("key")
        hostwatch.check_files(cfg, self.store, self.events.append)
        self.assertEqual([(e.detail["change"], e.severity) for e in self.events], [("created", "high"), ("changed", "medium")])

    def test_config(self):
        path = self.dir / "g.toml"
        path.write_text('auto_block = false\nnever_block = ["203.0.113.5"]\n')
        cfg = config.load(path, self.dir / "none")
        self.assertFalse(cfg.auto_block)
        for bad in ('typo = 1', 'auto_block = "yes"', 'never_block = ["home"]', 'x =', 'notify_min_severity = "loud"'):
            path.write_text(bad)
            with self.assertRaises(config.ConfigError):
                config.load(path, self.dir / "none")


if __name__ == "__main__":
    unittest.main()
