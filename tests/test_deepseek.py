"""DeepSeek as the AI. The stand-in server is as strict as DeepSeek's documentation says the real one is."""
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from guardian import cli, config, content
from guardian.config import Config
from guardian.engine import Engine
from guardian.events import Event, redact
from guardian.firewall import NullFirewall
from guardian.store import Store

try:
    import anthropic  # noqa: F401
    from guardian.analyst import MAX_ROUNDS, Analyst, read_answer
except ImportError:
    Analyst = None

GOOD = {"verdict": "attack", "severity": "high", "got_in": "no", "summary": "It was stopped.", "next_steps": ["Update"], "response": "none"}
KNOWN = {"model", "max_tokens", "messages", "system", "output_config", "tools"}


class DeepSeek(BaseHTTPRequestHandler):
    calls: list = []
    replies: list = []  # what to say, in order; the last one is repeated. A dict means: use this tool.
    status = 200

    def log_message(self, *args):
        pass

    def complaint(self, body) -> str:
        if self.path != "/anthropic/v1/messages" or self.headers["Authorization"] != "Bearer DEEPSEEK":
            return "wrong address or key"
        if set(body) - KNOWN or set(body["output_config"]) != {"effort"} or not body["model"].startswith("deepseek"):
            return "fields it does not know"
        if any(set(t) != {"name", "description", "input_schema"} for t in body.get("tools", [])):
            return "tool fields it does not know"
        for before, after in zip(body["messages"], body["messages"][1:]):
            if before["role"] == "assistant" and isinstance(before["content"], list):
                if not any(b["type"] == "thinking" for b in before["content"]):
                    return "the thinking has to be sent back"
                uses = {b["id"] for b in before["content"] if b["type"] == "tool_use"}
                if uses != {b["tool_use_id"] for b in after["content"] if isinstance(b, dict) and b["type"] == "tool_result"}:
                    return "a tool answer is missing"
        return ""

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        DeepSeek.calls.append((dict(self.headers), body))
        status, wrong = DeepSeek.status, self.complaint(body)
        reply = DeepSeek.replies[min(len(DeepSeek.calls), len(DeepSeek.replies)) - 1]
        said = {"type": "tool_use", "id": f"t{len(DeepSeek.calls)}", **reply} if isinstance(reply, dict) else {"type": "text", "text": reply}
        out = {"id": "m", "type": "message", "role": "assistant", "model": body["model"], "stop_sequence": None,
               "content": [{"type": "thinking", "thinking": "hm", "signature": "s"}, said],
               "stop_reason": "tool_use" if isinstance(reply, dict) else "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}
        if wrong:
            status, out = 422, {"error": {"message": wrong}}
        data = b"\n\n" + json.dumps(out).encode()  # it sends empty lines while it is thinking
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@unittest.skipIf(Analyst is None, "the anthropic package is not installed")
class Answers(unittest.TestCase):
    def setUp(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), DeepSeek)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        DeepSeek.calls, DeepSeek.replies, DeepSeek.status = [], [json.dumps(GOOD)], 200
        patch = mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "DEEPSEEK", "DEEPSEEK_BASE_URL": f"http://127.0.0.1:{server.server_port}/anthropic",
                                             "ANTHROPIC_API_KEY": "CLAUDE-KEY", "ANTHROPIC_AUTH_TOKEN": "CLAUDE-LOGIN", "ANTHROPIC_BASE_URL": "http://127.0.0.1:1"})
        patch.start()
        self.addCleanup(patch.stop)

    def analyse(self, severity="medium", request="GET /?id=1"):
        cfg = Config(docker=False, ai_model="deepseek-v4-pro")
        e = Engine(cfg, Store(":memory:"), NullFirewall(), block_private=True, own=[])
        number = e.process(Event("web", "sqli", "x", severity, 100, "198.51.100.7", detail={"request": request}))
        analyst = Analyst(cfg, e.store)
        analyst.client = analyst.client.with_options(max_retries=0)
        return analyst, analyst.analyse(e.store.row("SELECT * FROM incidents WHERE id=?", number))

    def test_an_incident_is_explained(self):
        analyst, answer = self.analyse()
        self.assertEqual((answer["summary"], analyst.problem, len(DeepSeek.calls)), ("It was stopped.", "", 1))
        headers, body = DeepSeek.calls[0]
        self.assertNotIn("CLAUDE", json.dumps(headers))
        for field in GOOD:
            self.assertIn(f'"{field}"', body["system"])

    def test_it_can_look_around(self):
        DeepSeek.replies = [{"name": "overview", "input": {}}, {"name": "events", "input": {"hours": "two"}}, json.dumps(GOOD)]
        analyst, answer = self.analyse("critical")
        self.assertEqual((analyst.problem, answer["summary"], len(DeepSeek.calls)), ("", "It was stopped.", 3))
        wrong = DeepSeek.calls[2][1]["messages"][-1]["content"][0]
        self.assertTrue(wrong["is_error"])  # nothing holds DeepSeek to the right input, so it is told what was wrong
        self.assertIn("hours, contains", wrong["content"])

    def test_text_around_the_answer_is_no_problem(self):
        for text in (f"```json\n{json.dumps(GOOD, indent=1)}\n```", f"Here it is: {json.dumps(GOOD)} Good luck!"):
            DeepSeek.calls, DeepSeek.replies = [], [text]
            self.assertEqual(self.analyse()[1]["verdict"], "attack")
            self.assertEqual(len(DeepSeek.calls), 1)

    def test_a_wrong_format_is_asked_for_once_more(self):
        DeepSeek.replies = ["It was an attack.", json.dumps(GOOD)]
        self.assertEqual(self.analyse()[1]["verdict"], "attack")
        DeepSeek.calls, DeepSeek.replies = [], [json.dumps({**GOOD, "response": "unblock"})]
        analyst, answer = self.analyse()
        self.assertEqual((answer, len(DeepSeek.calls), analyst.problem), (None, 2, "the answer was not in the expected format"))

    def test_the_number_of_requests_stays_limited(self):
        DeepSeek.replies = [{"name": "overview", "input": {}}]
        self.assertIsNone(self.analyse("critical")[1])
        self.assertEqual(len(DeepSeek.calls), MAX_ROUNDS)
        DeepSeek.calls, DeepSeek.replies = [], [{"name": "overview", "input": {}}] * (MAX_ROUNDS - 1) + ["no idea"]
        self.assertIsNone(self.analyse("critical")[1])
        self.assertEqual(len(DeepSeek.calls), MAX_ROUNDS)

    def test_problems_are_named(self):
        for DeepSeek.status, words in ((401, "key was rejected"), (402, "balance at DeepSeek is used up"), (429, "rate limited"), (503, "API error 503")):
            analyst, answer = self.analyse()
            self.assertIsNone(answer)
            self.assertIn(words, analyst.problem)

    def test_the_owner_can_ask(self):
        DeepSeek.replies = ["Nobody logged in."]
        analyst, _ = self.analyse()
        self.assertEqual(analyst.question("Did anyone log in?"), "Nobody logged in.")
        self.assertNotIn("JSON", DeepSeek.calls[-1][1]["system"])

    def test_the_commander_remembers_the_talk_for_a_while(self):
        DeepSeek.replies = ["Two <b>people</b> did."]
        analyst, chat = self.analyse()[0], []
        first = analyst.question("Who logged in?", chat)
        self.assertEqual([c[1:] for c in chat], [("Who logged in?", first)])
        analyst.question("And yesterday?", chat)
        sent = json.dumps(DeepSeek.calls[-1][1]["messages"])
        for words in ("Who logged in?", "You answered: Two", "The owner says now: And yesterday?"):
            self.assertIn(words, sent)
        self.assertNotIn("<b>", sent)  # an old answer can repeat what an attacker wrote
        chat[:] = [(time.time() - 3600, "Old question", "Old answer")]
        analyst.question("Hello?", chat)
        self.assertNotIn("Old", json.dumps(DeepSeek.calls[-1][1]["messages"]))
        DeepSeek.status = 429
        analyst.question("Still there?", chat)
        self.assertEqual([c[1] for c in chat], ["Hello?"])

    def test_without_its_key_nothing_is_sent_to_claude_instead(self):
        with mock.patch.dict(os.environ):
            del os.environ["DEEPSEEK_API_KEY"]
            analyst = Analyst(Config(ai_model="deepseek-flash"), Store(":memory:"))
        self.assertIsNone(analyst.client)
        self.assertIn("DEEPSEEK_API_KEY", analyst.problem)

    def test_nonsense(self):
        for text in ("", "{", "}{", "null", "[]", "5", json.dumps({**GOOD, "extra": 1}), json.dumps({**GOOD, "next_steps": "x"})):
            self.assertIsNone(read_answer(text), text)


class Choosing(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.settings, self.secrets = Path(folder.name, "guardian.toml"), Path(folder.name, "secrets.env")
        self.settings.write_text('# my own note\nauto_block = false\nai_model = "claude-opus-5-6"  # best\ndashboard_port = 9000\n')
        self.secrets.write_text("ANTHROPIC_API_KEY=old\nTELEGRAM_BOT_TOKEN=t\n")

    def setup_with(self, choice, key):
        real = config.load
        with mock.patch.object(config, "SECRETS_PATH", self.secrets), mock.patch.object(cli, "cmd_test", return_value=0) as test, \
                mock.patch.object(config, "load", lambda: real(self.settings, self.secrets)), mock.patch.dict(os.environ), \
                mock.patch.object(config, "set_model", lambda m, change=config.set_model: change(m, self.settings)), \
                mock.patch.object(cli.subprocess, "run"), mock.patch("builtins.input", side_effect=choice), mock.patch("builtins.print"), \
                mock.patch.object(cli.getpass, "getpass", side_effect=["", key]):
            for name in ("ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY"):
                os.environ.pop(name, None)
            cli.cmd_setup(config.load(), None)
            return test.call_args[0][0]

    def test_switching_to_deepseek_and_back(self):
        cfg = self.setup_with(["x", "2"], "new")
        self.assertEqual((cfg.ai_name, cfg.ai_model), ("DeepSeek", "deepseek-v4-pro"))
        self.assertEqual(self.settings.read_text(), '# my own note\nauto_block = false\nai_model = "deepseek-v4-pro"\ndashboard_port = 9000\n')
        self.assertEqual(self.secrets.read_text(), "ANTHROPIC_API_KEY=old\nTELEGRAM_BOT_TOKEN=t\nDEEPSEEK_API_KEY=new\n")
        self.assertEqual(self.setup_with(["1"], "").ai_name, "Claude")  # its key was still there

    def test_no_switch_without_a_key(self):
        before = self.settings.read_text()
        self.assertEqual(self.setup_with(["2"], "").ai_name, "Claude")
        self.assertEqual(self.setup_with([""], "").ai_name, "Claude")
        self.assertEqual(self.settings.read_text(), before)

    def test_settings_without_the_line(self):
        self.settings.write_text("auto_block = false\n")
        config.set_model("deepseek-flash", self.settings)
        self.assertEqual(config.load(self.settings, self.secrets).ai_key_name, "DEEPSEEK_API_KEY")

    def test_its_keys_are_recognised_as_secrets(self):
        key = "sk-" + "0123456789abcdef" * 2
        self.assertEqual(content.secrets_in(f"const k='{key}'".encode()), ["DeepSeek key"])
        self.assertNotIn(key, redact(f"GET /?x={key}"))


if __name__ == "__main__":
    unittest.main()
