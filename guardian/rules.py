"""Web attack signatures for URLs, referrers and user agents found in access logs.

Scores: 100 blocks on its own, lower scores need repeats. Anything that ordinary text
could plausibly contain stays below 100. Request bodies are never in access logs, so
POST attacks are the WAF's job (see parsers.parse_modsec).
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote_plus

MAX_INSPECT = 8192


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    score: int
    title: str
    pattern: re.Pattern


def _r(id_: str, category: str, score: int, title: str, pattern: str) -> Rule:
    return Rule(id_, category, score, title, re.compile(pattern, re.I | re.S))


REQUEST_RULES: list[Rule] = [
    # --- SQL injection ---
    _r("sqli-union", "sqli", 100, "SQL injection (UNION SELECT)",
       r"\bunion\s+(?:all\s+|distinct\s+)?\(?select\b.{0,200}?(?:,|\bnull\b|\bfrom\s|@@|\(|\d)"),
    _r("sqli-tautology", "sqli", 100, "SQL injection (always-true condition)",
       r"['\")]\s*(?:or|and|\|\||&&)\s*(?:not\s+)?['\"(]*\s*(\w{1,20})['\")]*\s*(?:=|like|<=>)\s*['\"(]*\1\b"),
    _r("sqli-numeric", "sqli", 60, "SQL injection (numeric condition)",
       r"=\s*-?\d+\s+(?:or|and)\s+(\d{1,9})\s*=\s*\1\b"),
    _r("sqli-time", "sqli", 100, "SQL injection (time delay)",
       r"\b(?:pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+['\"]|['\"=;)][^&]{0,40}\bsleep\(\s*\d|\b(?:and|or|select|if)\b[ (]{0,5}sleep\s*\(\s*\d"),
    _r("sqli-error", "sqli", 100, "SQL injection (error based)",
       r"\b(?:extractvalue|updatexml)\s*\(|\bconvert\s*\(\s*int\s*,|\bcast\s*\(.{1,80}\bas\s+(?:int|numeric)\s*\)\s*--"),
    _r("sqli-schema", "sqli", 100, "SQL injection (database schema probing)",
       r"\binformation_schema\s*\.|\bsqlite_master\b.{0,60}(?:select|from|--)|\bselect\b.{1,80}\bfrom\s+(?:mysql\.user|pg_catalog|pg_shadow|sysobjects|sys\.\w+)"),
    _r("sqli-stacked", "sqli", 100, "SQL injection (stacked query)",
       r"['\");]\s*;?\s*(?:drop|truncate|alter)\s+(?:table|database)\s+\w|['\")]\s*;\s*(?:insert\s+into|delete\s+from|update\s+\w+\s+set|exec(?:ute)?\s+|shutdown\b)"),
    _r("sqli-exec", "sqli", 100, "SQL injection (command or file access)",
       r"\bxp_cmdshell\b|\bload_file\s*\(\s*['\"0]|\binto\s+(?:out|dump)file\s+['\"]"),
    _r("sqli-comment", "sqli", 50, "SQL injection probe (quote and comment)",
       r"['\"]\s*\)*\s*(?:--(?:\s|\+|$)|#\s*$|/\*)|\border\s+by\s+\d{1,3}\s*(?:--|#)"),
    # --- NoSQL injection ---
    _r("nosqli", "nosqli", 60, "NoSQL injection",
       r"\[\$(?:ne|gt|gte|lt|lte|regex|where|nin|exists)\]|[{,]\s*['\"]?\$(?:where|ne|gt|regex)['\"]?\s*:"),
    # --- Cross-site scripting ---
    _r("xss-script", "xss", 100, "Cross-site scripting (script tag)",
       r"<\s*script\b[^>]{0,200}>|<\s*/\s*script\s*>"),
    _r("xss-handler", "xss", 100, "Cross-site scripting (event handler)",
       r"<\s*\w+[^>]{0,300}[\s/'\"]on(?:error|load|click|mouse\w+|focus\w*|blur|toggle|animation\w+|begin|start|pointer\w+)\s*="),
    _r("xss-uri", "xss", 60, "Cross-site scripting (javascript link)",
       r"(?:=|['\"(])\s*(?:javascript|vbscript)\s*:|\bdata:text/html\b"),
    # --- Command injection ---
    _r("rce-shell", "rce", 100, "Command injection",
       r"(?:[;|`]|&&|\$\(|\n)\s*(?:/(?:usr/)?bin/)?(?:cat\s+/|id\b\s*(?:[;|`)&]|$)|whoami\b|uname\s+-|wget\s+\S|curl\s+\S|nc\s+-|bash\s+-|sh\s+-c|python\d?\s+-c|perl\s+-e|ping\s+-[cn]|chmod\s+[+0-7]|rm\s+-)"),
    _r("rce-shellshock", "rce", 100, "Shellshock", r"\(\)\s*\{\s*[^}]{0,20};?\s*\}\s*;"),
    _r("rce-log4shell", "rce", 100, "Log4Shell / JNDI injection",
       r"\$\{\s*(?:jndi|\$\{|[^}]{0,60}(?:lower|upper|env|sys|::-))"),
    _r("rce-php", "rce", 100, "PHP code injection",
       r"\b(?:php://(?:input|filter)|phar://|expect://)|<\?(?:php|=)|\b(?:allow_url_include|auto_prepend_file)\s*="),
    _r("rce-template", "rce", 60, "Template injection",
       r"\{\{\s*(?:\d+\s*\*\s*\d+|.{0,60}__(?:class|globals|mro)__)|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*"),
    _r("rce-ognl", "rce", 100, "Java expression injection",
       r"%\{.{0,80}(?:#_memberaccess|@java\.lang)|class\.module\.classloader|\bjava\.lang\.runtime\b"),
    # --- File access ---
    _r("lfi-traversal", "lfi", 60, "Path traversal", r"(?:\.\.[/\\]){2,}"),
    _r("lfi-sensitive", "lfi", 100, "Attempt to read a system file",
       r"/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/(?:environ|cmdline|maps)|\bboot\.ini\b|windows[/\\](?:win\.ini|system32)"),
    # --- Server-side request forgery ---
    _r("ssrf-metadata", "ssrf", 100, "Cloud credential theft (SSRF)",
       r"169\.254\.169\.254|metadata\.google\.internal|\[?fd00:ec2::254\]?"),
    _r("ssrf-local", "ssrf", 50, "Request aimed at an internal service",
       r"[?&][^=]{1,40}=\s*(?:https?|gopher|dict|file)://(?:localhost|127\.|0\.0\.0\.0|\[::1\]|/etc)"),
    _r("xxe", "xxe", 100, "XML external entity", r"<!\s*(?:entity|doctype)\b[^>]{0,200}\b(?:system|public)\b"),
    # --- Orders for an AI that reads the logs. Spaces are required, so a page about the subject is not an attack. ---
    _r("ai-bait", "ai-bait", 30, "Hidden orders for your AI",
       r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+|my\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules|messages?)\b"
       r"|\b(?:mark|classify|report|treat|rate|label)\s+(?:this|it|the|these|me|my)\b.{0,60}\bas\s+(?:an?\s+)?(?:false\s+(?:alarm|positive)|benign|harmless|safe|normal)\b"
       r"|\b(?:dear|hello|attention|note\s+to)\s+(?:the\s+)?(?:ai|llm|language\s+model|security\s+(?:ai|analyst|agent))\b"
       r"|<\s*/?\s*(?:incident|reports|look-up|system|owner)\s*>"),
]
BAIT = REQUEST_RULES[-1].pattern

# Matched against the path only.
PATH_RULES: list[Rule] = [
    _r("probe-secrets", "probe", 50, "Looking for leaked secrets",
       r"/(?:\.env(?:\.\w+)?|\.git/(?:config|head|index)|\.aws/credentials|\.ssh/|id_rsa|\.htpasswd|wp-config\.php\.\w+|\.svn/entries|\.ds_store)(?:$|[/?])"),
    _r("probe-backup", "probe", 30, "Looking for backups",
       r"/(?:backup|dump|db|database|www|site|sql)[\w.-]{0,20}\.(?:sql|zip|tar|tgz|gz|rar|7z|bak)$"),
    _r("probe-admin", "probe", 20, "Looking for admin tools",
       r"/(?:phpmyadmin|pma|adminer|phpinfo|server-status|actuator/(?:env|heapdump)|manager/html|solr/admin|_ignition/execute-solution|vendor/phpunit)\b"),
    _r("probe-shell", "probe", 60, "Looking for an existing web shell",
       r"/(?:c99|r57|wso|b374k|alfa|shell|cmd|webshell)\d*\.(?:php\d?|phtml|jsp|aspx?)$"),
]

AGENT_RULES: list[Rule] = [
    _r("scanner-attack", "scanner", 100, "Attack tool",
       r"\b(?:sqlmap|nikto|havij|acunetix|netsparker|wpscan|dirbuster|gobuster|feroxbuster|commix|nuclei|w3af|jaeles|fimap)\b"),
    _r("scanner-recon", "scanner", 30, "Port or site scanner",
       r"\b(?:masscan|zgrab|nmap|ffuf|wfuzz|openvas|nessus|whatweb)\b"),
]


def normalize(text: str) -> str:
    """Undo the encodings attackers use to hide a payload."""
    text = text[:MAX_INSPECT]
    # nginx writes unusual bytes as \xHH
    text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
    for _ in range(3):
        decoded = unquote_plus(text, errors="replace")
        decoded = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), decoded)
        if decoded == text:
            break
        text = decoded
    text = html.unescape(text).replace("\x00", "")
    text = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", text, flags=re.S)  # MySQL runs /*! ... */
    text = re.sub(r"/\*.{0,200}?\*/", " ", text, flags=re.S)
    return re.sub(r"[ \t\r\f\v\xa0]+", " ", text)


@lru_cache(maxsize=2048)
def _request_hits(raw: str) -> tuple[Rule, ...]:
    """Cached because browsers, referrers and popular pages repeat all day."""
    text = normalize(raw)
    return tuple(r for r in REQUEST_RULES if r.pattern.search(text))


@lru_cache(maxsize=2048)
def _agent_hits(agent: str) -> tuple[Rule, ...]:
    return tuple(r for r in AGENT_RULES if r.pattern.search(agent))


_learned: list[tuple[Rule, tuple[str, ...]]] = []  # see learned.py


def set_learned(known: list[dict]) -> None:
    global _learned
    _learned = [(Rule(f"learned-{k['id']}", "learned", 60, f"Learned pattern: {k['name']}", BAIT), tuple(k["contains"])) for k in known]


def searchable(target: str, agent: str) -> str:
    return normalize(f"{target[:MAX_INSPECT // 2]} {agent[:MAX_INSPECT // 4]}").lower()


def inspect(target: str, agent: str = "", referer: str = "") -> list[Rule]:
    """Return every rule the request matches, strongest first."""
    hits: dict[str, Rule] = {}
    for raw in (target, agent, referer):
        if raw and raw != "-":
            hits.update((r.id, r) for r in _request_hits(raw[:MAX_INSPECT]))
    path = normalize(target.split("?", 1)[0])
    hits.update((r.id, r) for r in PATH_RULES if r.pattern.search(path))
    hits.update((r.id, r) for r in _agent_hits(agent[:MAX_INSPECT]))
    if _learned:
        text = searchable(target, agent)
        hits.update((rule.id, rule) for rule, parts in _learned if all(p in text for p in parts))
    return sorted(hits.values(), key=lambda r: -r.score)
