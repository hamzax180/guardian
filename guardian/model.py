"""One conversation with the AI company the owner chose: look-ups, answer formats, failures and the daily token limit.

Several conversations can run at the same time, so nothing about one of them is kept on the object.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field

from .config import Config
from .lookups import TOOLS, Lookups
from .store import Store

log = logging.getLogger("guardian.model")
DEEPSEEK_URL = "https://api.deepseek.com/anthropic"  # it speaks the same protocol as Claude, so the same package works
AGAIN = "Guardian: that was not in the required format. Send only the JSON object, with exactly the fields you were given."
LAST = "Guardian: that was the last look-up. Answer now with what you have."
NO_TOKENS = "the daily token limit (ai_tokens_per_day) is reached"


# --- answer formats. Claude is held to a schema by its API; DeepSeek is only told about it. Both are checked here. ---
def fits(schema: dict, value) -> bool:
    if "anyOf" in schema:
        return any(fits(s, value) for s in schema["anyOf"])
    kind = schema["type"]
    if kind == "object":
        return (isinstance(value, dict) and set(value) == set(schema["properties"])
                and all(fits(spec, value[name]) for name, spec in schema["properties"].items()))
    if kind == "array":
        return isinstance(value, list) and all(fits(schema["items"], v) for v in value)
    if kind == "null":
        return value is None
    if kind == "boolean":
        return isinstance(value, bool)
    return isinstance(value, str) and ("enum" not in schema or value in schema["enum"])


def example(schema: dict):
    if "anyOf" in schema:
        return example(schema["anyOf"][0])
    kind = schema["type"]
    if kind == "object":
        return {name: example(spec) for name, spec in schema["properties"].items()}
    if kind == "array":
        return [example(schema["items"])]
    return "true|false" if kind == "boolean" else "|".join(schema.get("enum", ["text"]))


def in_words(schema: dict) -> str:
    empty = [name for name, spec in schema["properties"].items() if "anyOf" in spec]
    return ("\n\nAnswer with one JSON object and nothing else, with exactly these fields. Where values are separated by |, use one of them"
            + (f". {', '.join(empty)} may also be null" if empty else "") + ":\n" + json.dumps(example(schema)))


def read_answer(text: str, schema: dict) -> dict | None:
    """The JSON in a reply, also when the model put a code fence or a sentence around it."""
    for part in (text, text[text.find("{"):text.rfind("}") + 1]):
        try:
            answer = json.loads(part)
        except ValueError:
            continue
        if fits(schema, answer):
            return answer
    return None


def fence(text: str) -> str:
    """Closing tags must not be forgeable from inside the data."""
    return text.replace("<", "\\u003c").replace(">", "\\u003e")


@dataclass
class Reply:
    value: dict | str | None = None
    problem: str = ""
    tokens: int = 0
    looked: list[str] = field(default_factory=list)   # look-ups that gave an answer
    messages: list = field(default_factory=list)      # to go on with the same conversation


class Model:
    def __init__(self, cfg: Config, store: Store, docker=None):
        self.cfg, self.store = cfg, store
        self.lookups = Lookups(cfg, store, docker)
        self.client, self.problem = None, ""
        self.deepseek = cfg.ai_name == "DeepSeek"
        self._counting = threading.Lock()
        key = os.environ.get(cfg.ai_key_name)
        if not cfg.ai_enabled:
            self.problem = "turned off in the settings"
        elif not key:
            self.problem = f"no {cfg.ai_key_name} in /etc/guardian/secrets.env"
        else:
            try:
                import anthropic
                if self.deepseek:
                    # with the key given here, the package leaves any Claude key or login on this machine alone
                    self.client = anthropic.Anthropic(api_key=key, base_url=os.environ.get("DEEPSEEK_BASE_URL", DEEPSEEK_URL),
                                                      timeout=90.0, max_retries=1)
                else:
                    self.client = anthropic.Anthropic(timeout=90.0, max_retries=1)
            except ImportError:
                self.problem = "the anthropic package is not installed"

    # --- the bill ---
    def used_today(self) -> dict:
        used = self.store.get("ai_tokens", {})
        return used if used.get("day") == time.strftime("%Y-%m-%d") else {"day": time.strftime("%Y-%m-%d"), "read": 0, "again": 0, "written": 0}

    def tokens_left(self) -> int:
        used = self.used_today()
        return self.cfg.ai_tokens_per_day - used["read"] - used["again"] - used["written"]

    def _count(self, usage) -> int:
        """What the company says it charged for. Text it had read a moment ago is much cheaper, so it is kept apart."""
        def number(name: str) -> int:
            return getattr(usage, name, None) or 0
        read, again = number("input_tokens") + number("cache_creation_input_tokens"), number("cache_read_input_tokens")
        with self._counting:
            used = self.used_today()
            self.store.set("ai_tokens", {"day": used["day"], "read": used["read"] + read, "again": used["again"] + again,
                                         "written": used["written"] + number("output_tokens")})
        return read + again + number("output_tokens")

    # --- talking ---
    def _send(self, system: str, messages: list, tools: bool, schema: dict | None, effort: str, wait: float):
        shared = {"model": self.cfg.ai_model, "max_tokens": 16000, "messages": messages, "timeout": wait}
        if self.deepseek:
            # only the fields its documentation lists; it would ignore or refuse the others
            plain = [{k: t[k] for k in ("name", "description", "input_schema")} for t in TOOLS]
            return self.client.messages.create(**shared, system=system + (in_words(schema) if schema else ""), output_config={"effort": effort},
                                               **({"tools": plain} if tools else {}))
        output = {"format": {"type": "json_schema", "schema": schema}} if schema else {}
        return self.client.beta.messages.create(**shared, system=system, output_config={"effort": effort, **output},
                                                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
                                                **({"tools": TOOLS, "cache_control": {"type": "ephemeral"}} if tools else {}))

    def talk(self, system: str, text: str, brief: str = "", *, schema: dict | None = None, tools: bool = False, rounds: int = 6,
             effort: str = "", wait: float = 90.0, seen=None, go_on: Reply | None = None) -> Reply:
        """One question, with as many rounds of look-ups as it needs. `seen` is told about every look-up.

        With go_on, `text` continues that earlier conversation. What was said before is never changed.
        """
        import anthropic
        reply = Reply(looked=list(go_on.looked)) if go_on else Reply()
        messages = (go_on.messages if go_on else []) + [{"role": "user", "content": f"{text}\n\n{brief}" if brief else text}]
        asked_again = sent_again = False
        try:
            turn = 0
            while turn < rounds:
                turn += 1
                if self.tokens_left() <= 0:
                    reply.problem = NO_TOKENS
                    return reply
                response = self._send(system, messages, tools, schema, effort or self.cfg.ai_effort, wait)
                reply.tokens += self._count(response.usage)
                if response.stop_reason == "schema_enforcement_failed" and not sent_again:
                    sent_again = True  # nothing of this answer may be used; the same request can succeed
                    continue
                if response.stop_reason == "end_turn":
                    # the last text block holds the answer
                    answer = next((b.text for b in reversed(response.content) if b.type == "text"), "")
                    value = read_answer(answer, schema) if schema else answer
                    if value or not self.deepseek or asked_again or turn == rounds:
                        reply.value = value or None
                        reply.problem = "" if value else "the answer was not in the expected format" if schema else "it returned nothing"
                        reply.messages = messages + [{"role": "assistant", "content": response.content}]
                        return reply
                    asked_again = True
                    messages = messages + [{"role": "assistant", "content": response.content or "(empty)"}, {"role": "user", "content": AGAIN}]
                    continue
                if response.stop_reason != "tool_use" or turn == rounds:
                    reply.problem = f"no usable answer ({response.stop_reason})"
                    return reply
                results = []
                for block in response.content:
                    if block.type == "tool_use":
                        answer, wrong = self.lookups.run(block.name, block.input)
                        log.info("AI looked up %s %s", block.name, json.dumps(block.input)[:200])
                        if not wrong:
                            reply.looked.append(block.name)
                        if seen:
                            seen(block.name, block.input, answer, wrong)
                        results.append({"type": "tool_result", "tool_use_id": block.id, "content": answer, "is_error": wrong})
                if turn == rounds - 1:
                    results.append({"type": "text", "text": LAST})
                messages = messages + [{"role": "assistant", "content": response.content}, {"role": "user", "content": results}]
            reply.problem = "no usable answer"
        except anthropic.AuthenticationError:
            reply.problem = "the API key was rejected"
        except anthropic.RateLimitError:
            reply.problem = "rate limited"
        except anthropic.APIStatusError as exc:
            reply.problem = "the balance at DeepSeek is used up" if self.deepseek and exc.status_code == 402 else f"API error {exc.status_code}"
        except anthropic.APIConnectionError:
            reply.problem = "could not reach the API"
        except anthropic.APIError:
            reply.problem = "the API sent something unreadable"
        return reply
