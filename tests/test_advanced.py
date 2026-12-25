"""Docker and Caddy logs, traps, intruder checks, linking, learning, the AI's look-ups and the dashboard."""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from guardian import dashboard, lookups, notify, parsers, procwatch, responder, traps
from guardian.baseline import MIN_DAYS, STEP, Baseline
from guardian.config import Config
from guardian.containers import Container, Docker
from guardian.engine import Engine
from guardian.events import Event
from guardian.firewall import NullFirewall
from guardian.sources import Files
from guardian.store import Store

try:
    from guardian.analyst import MAX_ROUNDS, Analyst
    import anthropic  # noqa: F401
except ImportError:
    Analyst = None

CADDY = {"level": "info", "ts": 1798142346.1, "logger": "http.log.access", "msg": "handled request",
         "request": {"remote_ip": "198.51.100.9", "client_ip": "198.51.100.9", "method": "GET", "host": "x",
                     "uri": "/?id=1%27%20UNION%20SELECT%201,2--", "headers": {"User-Agent": ["curl/8.5.0"]}}, "status": 200}
CORAZA = {"transaction": {"client_ip": "198.51.100.9", "request": {"method": "POST", "uri": "/login", "headers": {"user-agent": ["curl/8"]}},
                          "is_interrupted": True},
          "messages": [{"message": "", "data": None, "error_message":
                        '[client "198.51.100.9"] Coraza: Warning. x [id "942100"] [msg "SQL Injection Attack Detected"] '
                        '[data "Matched Data: s"] [tag "attack-sqli"] [tag "OWASP_CRS/ATTACK-SQLI"]'}, {"error_message": None}]}


def engine(**settings):
    return Engine(Config(**settings), Store(":memory:"), NullFirewall(), block_private=True, own=[])


def inside(kind, title=None, **kw):
    return Event("test", kind, title or kind, kw.pop("severity", "high"), subject=kind, **kw)


class DockerLogs(unittest.TestCase):
    def test_caddy_directly_and_inside_docker(self):
        for line, parse in ((json.dumps(CADDY), "parse"),
                            (json.dumps({"log": json.dumps(CADDY) + "\n", "stream": "stderr"}), "parse_docker")):
            events = getattr(parsers.AccessLog(), parse)(line)
            self.assertEqual([(e.kind, e.ip) for e in events], [("sqli", "198.51.100.9")])

    def test_strange_lines_are_ignored(self):
        log = parsers.AccessLog()
        for line in ("{", "{}", '{"log": 5}', '{"logger":"http.log.access"}', '{"logger":"http.log.access","request":[],"status":1}',
                     '{"logger":"http.log.access","request":{"remote_ip":"x","method":"GET","uri":"/"},"status":200}'):
            self.assertEqual(log.parse(line) + log.parse_docker(line), [])

    def test_coraza_record(self):
        event, = parsers.parse_modsec(json.dumps(CORAZA))
        self.assertEqual((event.kind, event.ip, event.detail["status"], event.detail["waf_blocked"]), ("sqli", "198.51.100.9", 403, True))

    def test_only_containers_that_face_outside_are_read(self):
        with tempfile.TemporaryDirectory() as folder:
            boxes = []
            for name, public in (("front", {80: 80}), ("inner", {})):
                path = Path(folder, name)
                path.write_text("")
                boxes.append(Container("a" * 64, name, "x", log_path=str(path), public=public))
            docker = Docker(False)
            docker.running = lambda: boxes
            e, seen = engine(access_logs=[], modsec_logs=[], suricata_logs=[], falco_logs=[]), []
            files = Files(e.cfg, e, e.store, seen.append, docker)
            self.assertEqual([Path(p).name for p in files.tails], ["front"])
            Path(folder, "front").write_text(json.dumps({"log": json.dumps(CADDY) + "\n"}) + "\n")
            os.unlink(Path(folder, "front"))
            files.discover()  # the container was removed
            self.assertEqual((len(files.tails), len(seen)), (0, 1))

    def test_visits_are_counted(self):
        log = parsers.AccessLog()
        log.parse(json.dumps({**CADDY, "status": 502}))
        self.assertEqual(log.take_totals(), {"requests": 1, "errors": 1, "logins": 0})
        self.assertEqual(log.take_totals(), {})


class Falco(unittest.TestCase):
    def test_a_busy_container_is_one_incident(self):
        def subject(program, box):
            event, = parsers.parse_falco(json.dumps({"rule": "New program", "priority": "Critical",
                                                     "output_fields": {"proc.name": program, "container.name": box}}))
            return event.subject
        self.assertEqual(subject("a", "shop"), subject("b", "shop"))
        self.assertNotEqual(subject("a", "shop"), subject("a", "db"))
        for host in ("host", None, "<NA>"):
            self.assertNotEqual(subject("a", host), subject("b", host))


class BreakIns(unittest.TestCase):
    def stories(self, e):
        return e.store.rows("SELECT * FROM events WHERE kind='breakin'")

    def test_separate_signs_become_one_story(self):
        e = engine()
        e.process(Event("waf", "sqli", "SQL injection", "medium", 100, "198.51.100.7"))
        e.process(inside("webshell", "Web shell found: /var/www/x.php"))
        self.assertEqual(self.stories(e), [])
        e.process(inside("file-change", "Security file changed: /etc/passwd"))
        story, = self.stories(e)
        detail = json.loads(story["detail"])
        self.assertEqual(story["severity"], "critical")
        self.assertEqual(len(detail["timeline"]), 2)
        self.assertEqual(detail["attacked_just_before"], ["198.51.100.7"])
        e.process(inside("file-change", "again"))
        self.assertEqual(len(self.stories(e)), 1)

    def test_ordinary_administration_is_not_a_break_in(self):
        for kinds in (("file-change", "new-port", "decoy", "sensor-down", "tempexec"), ("webshell", "malware"), ("miner", "revshell")):
            e = engine()
            for kind in kinds:
                e.process(inside(kind))
            self.assertEqual(self.stories(e), [], kinds)

    def test_lockdown_only_when_asked_for(self):
        for on in (False, True):
            e = engine(auto_lockdown=on)
            e.process(inside("revshell"))
            e.process(inside("new-port"))
            self.assertEqual(e.firewall.locked, 3600 if on else 0)

    def test_long_details_stay_readable(self):
        text = Engine._fit({"a": "x" * 9000, "b": ["y" * 100] * 90, "c": 1})
        self.assertLessEqual(len(text), 4000)
        self.assertEqual(json.loads(text)["c"], 1)

    def test_doors_survive_a_restart(self):
        e = engine()
        e.close_port(6379)
        e.lockdown(600)
        again = Engine(e.cfg, e.store, NullFirewall(), block_private=True, own=[])
        again.start()
        self.assertEqual(again.firewall.closed, {6379})
        self.assertGreater(again.firewall.locked, 590)
        self.assertTrue(again.open_port(6379))
        again.unlock()
        self.assertEqual((again.store.get("closed_ports"), again.store.get("lockdown_until")), ([], 0))


@unittest.skipUnless(os.path.isdir("/proc/1"), "needs Linux")
class Programs(unittest.TestCase):
    def setUp(self):
        # a listener on this machine's own network address plays the attacker
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.0.2.1", 9))
        self.ip = probe.getsockname()[0]
        probe.close()
        self.listener = socket.create_server((self.ip, 0))
        self.port = self.listener.getsockname()[1]
        self.started = []

    def tearDown(self):
        for p in self.started:
            p.kill()
            p.wait()
        self.listener.close()

    def watch(self, **settings):
        e, seen = engine(**settings), []
        watcher = procwatch.Watcher(e.cfg, e, seen.append, Docker(False))
        time.sleep(0.4)
        watcher.check()
        mine = {p.pid for p in self.started}
        return e, watcher, [s for s in seen if s.detail["pid"] in mine or s.kind == "revshell"]

    def shell(self):
        s = socket.create_connection((self.ip, self.port))
        self.started.append(subprocess.Popen(["bash", "-i"], stdin=s, stdout=s, stderr=s, start_new_session=True))
        s.close()

    def test_a_remote_shell_is_stopped_and_blocked(self):
        self.shell()
        e, _, seen = self.watch()
        self.assertEqual([s.kind for s in seen], ["revshell"])
        self.assertIn("stopped", seen[0].detail)
        self.assertEqual(self.started[0].wait(5), -9)
        self.assertIn(self.ip, e.firewall.blocked)

    def test_it_only_reports_when_told_to(self):
        self.shell()
        e, watcher, seen = self.watch(auto_kill=False)
        self.assertNotIn("stopped", seen[0].detail)
        self.assertEqual(seen[0].action[0]["type"], "kill")
        self.assertIsNone(self.started[0].poll())
        again = []
        watcher.emit = again.append
        watcher.check()
        self.assertEqual(again, [])  # told once
        self.assertIn("stopped", responder.perform(seen[0].action[0], e))
        self.assertEqual(self.started[0].wait(5), -9)

    def test_ordinary_programs_are_left_alone(self):
        for command in ("while :; do echo x; sleep .1; done | cat > /dev/null", "sleep 9"):
            self.started.append(subprocess.Popen(["bash", "-c", command], stdin=subprocess.DEVNULL, start_new_session=True))
        self.assertEqual(self.watch()[2], [])

    def test_miner_and_temporary_program(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            fake = Path(folder, "xmrig")
            fake.write_bytes(Path("/bin/sleep").read_bytes())
            fake.chmod(0o700)
            self.started.append(subprocess.Popen([str(fake), "9"]))
            self.assertEqual({s.kind for s in self.watch()[2]}, {"miner", "tempexec"})

    def test_never_kills_a_different_program(self):
        self.started.append(subprocess.Popen(["sleep", "9"]))
        pid = self.started[0].pid
        started = procwatch._stat(pid)[2]
        self.assertFalse(procwatch.stop_program({"pid": pid, "started": started - 1}))
        self.assertFalse(procwatch.stop_program({"pid": 1, "started": procwatch._stat(1)[2]}))
        self.assertIsNone(self.started[0].poll())
        self.assertTrue(procwatch.stop_program({"pid": pid, "started": started}))


@unittest.skipUnless(os.path.isdir("/proc/1"), "needs Linux")
class Traps(unittest.TestCase):
    def run_watch(self, watch, cfg, store):
        seen, stop = [], threading.Event()
        thread = threading.Thread(target=watch, args=(cfg, store, seen.append, stop), daemon=True)
        thread.start()
        self.addCleanup(lambda: (stop.set(), thread.join(5)))
        return seen

    def wait_for(self, condition):
        end = time.time() + 5
        while not condition() and time.time() < end:
            time.sleep(0.05)
        self.assertTrue(condition())

    def test_ports(self):
        with socket.create_server(("127.0.0.1", 0)) as used, socket.create_server(("127.0.0.1", 0)) as free:
            taken, port = used.getsockname()[1], free.getsockname()[1]
            free.close()
            store = Store(":memory:")
            seen = self.run_watch(traps.watch_ports, Config(trap_ports=[taken, port]), store)
            self.wait_for(lambda: store.get("trap_ports") == [port])
            socket.create_connection(("127.0.0.1", port)).close()
            self.wait_for(lambda: seen)
            self.assertEqual((seen[0].kind, seen[0].ip, seen[0].score), ("trap", "127.0.0.1", 100))

    def test_decoy_files(self):
        with tempfile.TemporaryDirectory() as folder:
            bait, real = Path(folder, "bait.txt"), Path(folder, "real.txt")
            real.write_text("the owner's own file")
            store = Store(":memory:")
            seen = self.run_watch(traps.watch_decoys, Config(decoy_files=[str(bait), str(real)]), store)
            self.wait_for(lambda: store.get("decoys") == [str(bait)])
            time.sleep(0.3)
            real.read_text()
            bait.stat()
            time.sleep(1.2)
            self.assertEqual(seen, [])
            bait.read_text()
            self.wait_for(lambda: seen)
            self.assertEqual((seen[0].kind, seen[0].subject), ("decoy", str(bait)))
            self.assertEqual(real.read_text(), "the owner's own file")
            self.assertEqual(traps.remove_decoys(store), [str(bait)])
            self.assertTrue(real.exists())


class Learning(unittest.TestCase):
    def judge(self, usual, now, days=7, metric="bytes_out"):
        store, seen = Store(":memory:"), []
        bucket = int(time.time() // STEP * STEP)
        for day in range(1, days + 1):
            store.run("INSERT INTO traffic VALUES(?,?,?)", bucket - day * 86400, metric, usual)
            store.run("INSERT INTO traffic VALUES(?,?,?)", bucket - day * 86400 + 43200, metric, 9e9)  # busy at another hour
        store.run("INSERT INTO traffic VALUES(?,?,?)", bucket, metric, now)
        Baseline(Config(), store, seen.append, dict).close_bucket(bucket)
        return [s.kind for s in seen]

    def test_only_unusual_amounts_are_reported(self):
        self.assertEqual(self.judge(20e6, 5e9), ["traffic-out"])
        self.assertEqual(self.judge(4e9, 5e9), [])            # a nightly backup is normal at this hour
        self.assertEqual(self.judge(1e3, 90e6), [])           # many times normal, but still little
        self.assertEqual(self.judge(20e6, 5e9, days=MIN_DAYS - 1), [])  # too early to know
        self.assertEqual(self.judge(5, 900, metric="logins"), ["login-surge"])


class Lookups(unittest.TestCase):
    def test_only_known_and_well_formed_requests_run(self):
        look = lookups.Lookups(Config(), Store(":memory:"))
        for name, given in (("run", {}), ("__init__", {}), ("events", {}), ("events", {"hours": "1", "contains": ""}),
                            ("events", {"hours": True, "contains": ""}), ("overview", {"x": 1}), ("file_facts", ["/etc"])):
            self.assertTrue(look.run(name, given)[1], (name, given))
        for name, given in (("events", {"hours": 1e9, "contains": ""}), ("overview", {}), ("file_facts", {"path": "/no\0pe"}),
                            ("web_requests", {"ip": "1; rm -rf /"})):
            self.assertFalse(look.run(name, given)[1], name)

    def test_requests_of_one_address(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            for ip in ("1.2.3.4", "11.2.3.4", "1.2.3.45"):
                f.write(f'{ip} - - [24/Dec/2026:10:00:00 +0000] "GET /?password=hunter2 HTTP/1.1" 200 5 "-" "x"\n')
            f.flush()
            answer = lookups.Lookups(Config(access_logs=[f.name], docker=False), Store(":memory:")).web_requests("1.2.3.4")
        self.assertEqual((answer["requests_found"], answer["by_status"]), (1, {"200": 1}))
        self.assertNotIn("hunter2", answer["lines"][0])

    def test_file_contents_are_never_shown(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("SECRET-CONTENT")
            f.flush()
            self.assertNotIn("SECRET", lookups.Lookups(Config(), Store(":memory:")).run("file_facts", {"path": f.name})[0])


class Model(BaseHTTPRequestHandler):
    calls: list = []
    always_looks = False

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        Model.calls.append(body)
        looked = any(isinstance(m["content"], list) and m["role"] == "user" for m in body["messages"])
        if body.get("tools") and (Model.always_looks or not looked):
            content, stop = [{"type": "tool_use", "id": f"t{len(Model.calls)}", "name": "overview", "input": {}}], "tool_use"
        else:
            answer = {"verdict": "attack", "severity": "high", "got_in": "no", "summary": "Checked.", "next_steps": [], "response": "none"}
            content, stop = [{"type": "text", "text": json.dumps(answer) if "format" in body["output_config"] else "Nobody did."}], "end_turn"
        data = json.dumps({"id": "m", "type": "message", "role": "assistant", "model": body["model"], "stop_sequence": None, "content": content,
                           "stop_reason": stop, "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@unittest.skipIf(Analyst is None, "the anthropic package is not installed")
class Investigations(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.server.shutdown(), self.server.server_close()))
        os.environ.update(ANTHROPIC_API_KEY="test", ANTHROPIC_BASE_URL=f"http://127.0.0.1:{self.server.server_port}")
        Model.calls, Model.always_looks = [], False

    def analyse(self, severity, **settings):
        e = engine(docker=False, **settings)
        number = e.process(Event("web", "sqli", "x", severity, 100, "198.51.100.7"))
        analyst = Analyst(e.cfg, e.store)
        return analyst, analyst.analyse(e.store.row("SELECT * FROM incidents WHERE id=?", number))

    def test_serious_incidents_are_investigated(self):
        _, answer = self.analyse("high")
        self.assertEqual((answer["summary"], len(Model.calls)), ("Checked.", 2))
        first, second = Model.calls
        self.assertEqual(second["messages"][:1], first["messages"])  # history is only ever added to
        self.assertEqual(second["messages"][2]["content"][0]["type"], "tool_result")
        self.assertTrue(all(t["strict"] for t in first["tools"]))

    def test_small_ones_and_used_up_limits_get_a_single_request(self):
        self.analyse("medium")
        self.analyse("critical", ai_investigations_per_day=0)
        self.assertEqual(["tools" in c for c in Model.calls], [False, False])

    def test_it_cannot_look_around_forever(self):
        Model.always_looks = True
        analyst, answer = self.analyse("critical")
        self.assertIsNone(answer)
        self.assertEqual(len(Model.calls), MAX_ROUNDS)

    def test_the_owner_can_ask(self):
        e = engine(docker=False)
        analyst = Analyst(e.cfg, e.store)
        self.assertEqual(analyst.question("Did anyone get in?"), "Nobody did.")
        sent = []
        bot = notify.Telegram(Config(telegram_token="t", telegram_chat="5"))
        bot.call = lambda method, params, wait=20: sent.append(params.get("text"))
        commands = notify.Commands(bot, e.store, e, str, analyst.question)
        commands.handle({"message": {"chat": {"id": 5}, "text": "/ask did anyone get in?"}})
        end = time.time() + 5
        while len(sent) < 2 and time.time() < end:
            time.sleep(0.02)
        self.assertEqual(sent, ["Looking into it...", "Nobody did."])


class Buttons(unittest.TestCase):
    def test_commands_and_undo(self):
        e, sent = engine(), []
        bot = notify.Telegram(Config(telegram_token="t", telegram_chat="5"))
        bot.call = lambda method, params, wait=20: sent.append(params)
        commands = notify.Commands(bot, e.store, e, str)

        def say(text, chat=5):
            commands.handle({"message": {"chat": {"id": chat}, "text": text}})

        say("/lockdown", chat=6)
        self.assertEqual((e.firewall.locked, sent), (0, []))
        say("/closeport 6379")
        self.assertEqual(e.firewall.closed, {6379})
        undo = sent[-1]["reply_markup"]["inline_keyboard"][0][0]
        self.assertEqual(undo["text"], "Reopen port 6379")
        commands.handle({"callback_query": {"id": "1", "data": undo["callback_data"], "message": {"chat": {"id": 5}}}})
        self.assertEqual(e.firewall.closed, set())
        for bad in ("/closeport", "/closeport 99999", "/closeport 22; reboot"):
            say(bad)
        self.assertEqual(e.firewall.closed, set())
        say("/lockdown")
        self.assertEqual(e.firewall.locked, 3600)
        say("/unlock")
        self.assertEqual(e.firewall.locked, 0)

    def test_an_incident_can_offer_several_actions(self):
        e = engine()
        number = e.process(inside("miner", action=[{"type": "kill", "pid": 1, "started": 1, "name": "x"},
                                                   {"type": "pause", "container": "a" * 64, "name": "shop"}]))
        names = [n for n, _ in notify.Dispatcher(e.cfg, e.store, e, None, None)._buttons(
            e.store.row("SELECT * FROM incidents WHERE id=?", number))]
        self.assertEqual(names, ["Stop program", "Pause container shop", "Ignore from now on"])


class Page(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.e = engine(state_dir=self.folder.name)
        self.asked = []
        self.server = dashboard.Dashboard(self.e.cfg, self.e.store, self.e, self.commander).server(0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.server.shutdown(), self.server.server_close()))
        self.key = dashboard.token(self.e.cfg)

    def commander(self, question, chat, seen):
        self.asked.append(question)
        if question == "broken":
            return "The AI could not answer: rate limited."
        seen("programs", {}, "[]", False)
        chat.append((time.time(), question, "Nobody did."))
        return "Nobody did."

    def ask(self, path, body=None, key=None, host=None):
        request = urllib.request.Request(f"http://127.0.0.1:{self.server.server_port}{path}", json.dumps(body).encode() if body is not None else None,
                                         {"Authorization": f"Bearer {self.key if key is None else key}", **({"Host": host} if host else {})})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                return reply.status, reply.read(), reply.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers

    def test_the_door(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(os.stat(Path(self.folder.name, "dashboard.token")).st_mode & 0o77, 0)
        status, _, headers = self.ask("/", key="")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.ask("/api/state", key="wrong")[0], 401)
        self.assertEqual(self.ask("/api/act", {"do": "lockdown"}, key="wrong")[0], 401)
        self.assertEqual(self.ask("/api/state", host="evil.example")[0], 403)
        self.assertEqual(self.e.firewall.locked, 0)

    def test_state_and_actions(self):
        number = self.e.process(Event("web", "sqli", "<img src=x onerror=alert(1)>", "medium", 100, "198.51.100.7"))
        for hours in (24, 168, 720, 5):
            status, body, _ = self.ask(f"/api/state?hours={hours}")
            self.assertEqual((status, sum(v for _, v in json.loads(body)["attacks"])), (200, 1), hours)
        [shown] = json.loads(body)["incidents"]
        self.assertEqual((shown["blocked"], shown["got_in"]), (True, None))
        self.e.process(Event("log", "login", "New SSH login as root", "medium", 0, "198.51.100.8"))
        self.e.process(Event("web", "lfi", "worse", "high", 100, "198.51.100.7"))
        self.e.process(Event("waf", "protocol", "Malformed request", "info", 5, "198.51.100.9"))
        found = json.loads(self.ask("/api/state")[1])
        attacker, quiet = found["sources"]  # someone who logs in is not an attacker
        self.assertEqual((quiet["ip"], quiet["severity"], found["severity"]["low"]), ("198.51.100.9", "low", 1))
        self.assertEqual((attacker["ip"], attacker["blocked"], attacker["severity"], attacker["count"], found["source_total"]), ("198.51.100.7", True, "high", 2, 2))
        found = json.loads(self.ask(f"/api/incident?id={number}")[1])
        self.assertTrue(found["is_blocked_now"])
        self.assertEqual(self.ask("/api/act", {"do": "unblock", "ip": "198.51.100.7"})[0], 200)
        self.assertEqual(self.e.firewall.blocked, {})
        self.assertFalse(json.loads(self.ask("/api/state")[1])["incidents"][0]["blocked"])
        for wish in ({"do": "kill", "pid": 1}, {"do": "offered", "incident": number, "number": 0}, {"do": "offered", "incident": "1", "number": 0},
                     {"do": "close_port", "port": "22"}, {"do": "block", "ip": "x"}, [1], {}):
            self.assertEqual(self.ask("/api/act", wish)[0], 400, wish)
        self.assertEqual(self.ask("/api/ask", {"question": "Did anyone get in?"}, key="wrong")[0], 401)
        self.assertEqual(json.loads(self.ask("/api/ask", {"question": "Did anyone get in?"})[1]), {"answer": "Nobody did.", "answered": True})
        self.assertEqual(json.loads(self.ask("/api/asked")[1]), {"steps": ["Checked the running programs"]})
        self.assertEqual(json.loads(self.ask("/api/ask", {"question": "broken"})[1])["answered"], False)
        self.assertEqual(self.asked.pop(), "broken")
        for wish in ({}, {"question": " "}, {"question": 5}, {"question": "x" * 6000}):
            self.assertEqual(self.ask("/api/ask", wish)[0], 400)
        self.assertEqual(self.asked, ["Did anyone get in?"])
        for path, status in (("/api/incident?id=x", 400), ("/api/incident?id=99", 404), ("/../secrets.env", 404)):
            self.assertEqual(self.ask(path)[0], status)


if __name__ == "__main__":
    unittest.main()
