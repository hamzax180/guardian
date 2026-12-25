"""Judges what is inside a file or a web page. Never runs, follows or stores any of it."""
from __future__ import annotations

import re
import zlib

# --- is this file still what its name says? ---
TEXT = {".txt", ".csv", ".json", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".php", ".html", ".htm", ".css", ".scss", ".py", ".rb",
        ".go", ".java", ".md", ".sql", ".xml", ".yml", ".yaml", ".env", ".conf", ".ini", ".sh", ".svg", ".vue", ".log"}
_ZIP, _OLE = (b"PK\x03\x04", b"PK\x05\x06"), (b"\xd0\xcf\x11\xe0",)
MAGIC = {".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".png": (b"\x89PNG",), ".gif": (b"GIF8",),
         ".pdf": (b"%PDF", b"\xef\xbb\xbf%PDF"), ".zip": _ZIP, ".docx": _ZIP + _OLE, ".xlsx": _ZIP + _OLE, ".pptx": _ZIP + _OLE,
         ".odt": _ZIP, ".ods": _ZIP, ".epub": _ZIP, ".jar": _ZIP, ".doc": _OLE + _ZIP + (b"{\\rtf",), ".xls": _OLE + _ZIP,
         ".gz": (b"\x1f\x8b",), ".tgz": (b"\x1f\x8b",), ".xz": (b"\xfd7zXZ",), ".zst": (b"\x28\xb5\x2f\xfd",), ".bz2": (b"BZh",),
         ".7z": (b"7z\xbc\xaf",), ".sqlite": (b"SQLite format 3",), ".sqlite3": (b"SQLite format 3",), ".webp": (b"RIFF",),
         ".avi": (b"RIFF",), ".wav": (b"RIFF",), ".psd": (b"8BPS",)}
PRECIOUS = set(MAGIC) | {".csv", ".sql", ".txt", ".mp4", ".mov", ".dump", ".bak", ".db", ".tar"}
_OWNER_ENCRYPTS = (".gpg", ".age", ".enc", ".asc", ".aes")  # people encrypt their own files too
_CONTROL = bytes(b for b in range(32) if b not in b"\t\n\r\f\x1b") + b"\x7f"
RANSOM_NOTE = re.compile(r"(?:decrypt|recover|restore|ransom|unlock)[\w .-]{0,40}\.(?:txt|html?|hta)$|^(?:how.to|readme).{0,12}"
                         r"(?:decrypt|recover|restore|files)", re.I)


def is_text(data: bytes) -> bool:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 is half zeros
        return True
    return len(data) - len(data.translate(None, _CONTROL)) <= len(data) * 0.04


def scrambled(name: str, data: bytes) -> bool:
    """True when a file whose name promises readable content no longer has it, as after encryption."""
    if len(data) < 64:
        return False
    if data.startswith((b"Salted__", b"U2FsdGVkX1")):
        return True
    parts = name.lower().split(".")
    for part in reversed(parts[1:]):  # photo.jpg.locked should still be a photo
        suffix = "." + part
        if suffix in MAGIC:
            return not data.startswith(MAGIC[suffix])
        if suffix in TEXT:
            return not is_text(data) and not (suffix == ".ts" and data[:1] == b"G")  # also a video format
    return False


def owner_encrypted(name: str) -> str | None:
    """The original's name, if this looks like a deliberately encrypted copy."""
    return next((name[:-len(s)] for s in _OWNER_ENCRYPTS if name.lower().endswith(s)), None)


# --- code that should not be on your website ---
PROGRAM = (".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".cgi")
PAGE = (".js", ".mjs", ".html", ".htm", ".twig", ".tpl", ".ejs", ".hbs", ".vue", ".jsx", ".tsx", ".liquid")
SITE_CODE = PROGRAM + PAGE + (".py", ".rb", ".htaccess")
INPUT = rb"(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|\$\{?['\"]?_(?:GET|POST)|php://input)"
WEB_SHELL = re.compile(
    rb"(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(\s*"
    rb"(?:@|\(|stripslashes\s*\(|trim\s*\(|urldecode\s*\()*\s*" + INPUT +
    rb"|(?:eval|assert)\s*\(\s*@?(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\("
    rb"|" + INPUT + rb"\s*\[[^\]]{1,40}\]\s*\(\s*" + INPUT +
    rb"|preg_replace\s*\(\s*['\"].{1,40}/[a-z]*e[a-z]*['\"]\s*,\s*" + INPUT +
    rb"|Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter"
    rb"|\b(?:c99shell|r57shell|b374k|weevely|WSOsetcookie|FilesMan)\b", re.I | re.S)
_CARD = re.compile(rb"card[-_ ]?num|cardnumber|cc[-_]?num|cc[-_]?exp|\bcvv2?\b|\bcvc2?\b|security[-_ ]?code|ccnumber", re.I)
_SEND = re.compile(rb"(?:sendBeacon\s*\(|fetch\s*\(|\.open\s*\(\s*['\"](?:POST|GET)['\"]\s*,|new\s+WebSocket\s*\(|"
                   rb"new\s+Image\s*\(?\s*\)?\s*[;.)]{0,2}[^;]{0,40}\.src\s*=|\.src\s*=)\s*"
                   rb"(?:(?:atob|unescape|decodeURIComponent)\s*\(|['\"`](?:https?:|wss?:)?//([\w.-]+))", re.I)
_PAYMENT = re.compile(rb"(?:^|\.)(?:stripe|paypal|paypalobjects|braintreegateway|braintree-api|adyen|squareup|squarecdn|checkout|"
                      rb"razorpay|mollie|klarna|klarnacdn|authorize|2checkout|paddle|recurly|chargebee|worldpay|cybersource|"
                      rb"shopify|google|gstatic|apple|amazon|paytabs|tap|myfatoorah|hyperpay|moyasar|payfort|paymob)\.(?:[a-z]{2,8}|co\.[a-z]{2})$", re.I)
_HIDDEN_CODE = re.compile(rb"\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(|"
                          rb"\beval\s*\(\s*String\.fromCharCode\s*\(", re.I)
_DEFACED = re.compile(rb"<(?:title|h1|h2|center)[^>]{0,80}>[^<]{0,60}\b(?:hacked|h4cked|pwned|0wned|owned|defaced)\s+by\b", re.I)
_SCRIPT_HOST = re.compile(rb"<script\b[^>]{0,300}?\bsrc\s*=\s*['\"]?(?:https?:)?//([\w.-]{3,253})", re.I)
UPLOADS = re.compile(r"/(?:uploads?|user[-_]?files|media|avatars?|attachments?)/", re.I)


def suspicious(path: str, data: bytes) -> tuple[str, str, str, bytes] | None:
    """(kind, title, severity, the part that gave it away) for code an attacker leaves on a website."""
    name = path.lower()
    if name.endswith(PROGRAM) or name.endswith(".htaccess"):
        found = WEB_SHELL.search(data)
        if found:
            return "webshell", f"Web shell found: {path}", "critical", found[0]
    if name.endswith(PAGE) or name.endswith(PROGRAM):
        if _CARD.search(data):
            for found in _SEND.finditer(data):
                if not found[1] or not _PAYMENT.search(found[1]) and _far(found[1]):
                    # only when the card fields and the sending are part of the same piece of code
                    near = data[max(0, found.start() - 3000):found.end() + 3000]
                    if _CARD.search(near) and re.search(rb"\.value\b|FormData|serialize", near):
                        return "skimmer", f"Card-stealing script found: {path}", "critical", found[0]
        found = _HIDDEN_CODE.search(data)
        if found:
            return "hidden-code", f"Hidden code found in a website file: {path}", "high", found[0]
        found = _DEFACED.search(data)
        if found:
            return "defaced", f"Website page was defaced: {path}", "critical", found[0]
    return None


def _far(host: bytes) -> bool:
    return b"." in host and not host.startswith((b"127.", b"localhost")) and not host.lower().endswith((b"w3.org", b"schema.org"))


def script_hosts(data: bytes) -> set[str]:
    return {h.decode("ascii", "replace").lower() for h in _SCRIPT_HOST.findall(data)}


# --- secrets ---
SECRET_KEYS = [(name, re.compile(pattern)) for name, pattern in (
    ("AWS access key", rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Stripe secret key", rb"\b[sr]k_live_[0-9a-zA-Z]{20,}"),
    ("GitHub token", rb"\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_\w{60,})"),
    ("Anthropic key", rb"\bsk-ant-[\w-]{30,}"),
    ("DeepSeek key", rb"\bsk-[a-f0-9]{32}\b"),
    ("OpenAI key", rb"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}"),
    ("Slack token", rb"\bxox[abprs]-[0-9A-Za-z-]{20,}"),
    ("SendGrid key", rb"\bSG\.[\w-]{20,24}\.[\w-]{40,}"),
    ("Telegram bot token", rb"\b\d{8,10}:AA[\w-]{33}\b"),
    ("private key", rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    ("database address with password", rb"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@'\"]{0,64}:[^\s:/@'\"]{4,}@[\w.-]+"),
)]


def secrets_in(data: bytes) -> list[str]:
    """Which kinds of secret this contains. The secret itself is never returned."""
    return [name for name, pattern in SECRET_KEYS if pattern.search(data)]


# What a secret file looks like when a visitor can really download it, not just an error page with status 200.
_HTML = re.compile(rb"^\s*(?:<!doctype|<html|<\?xml|<head|<body)", re.I)
SECRET_FILES = {
    "settings with passwords (.env)": re.compile(rb"(?:^|\n)\s*(?:export )?[A-Z][A-Z0-9_]{2,60}\s*=\s*\S+.*(?:\n[^\n]*)*?\n\s*(?:export )?[A-Z][A-Z0-9_]{2,60}\s*="),
    "your source code history (.git)": re.compile(rb"^ref: refs/|^\[core\]"),
    "a database copy": re.compile(rb"\b(?:CREATE TABLE|INSERT INTO|PostgreSQL database dump|MySQL dump)\b"),
    "a private key": re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "cloud login keys": re.compile(rb"aws_secret_access_key\s*=", re.I),
    "website settings with passwords": re.compile(rb"<\?php[\s\S]{0,8000}(?:DB_PASSWORD|\$db_?pass)", re.I),
    "website passwords (.htpasswd)": re.compile(rb"^[^\s:<]{1,64}:(?:\$(?:apr1|2[aby]|5|6)\$|\{SHA\})"),
}


def secret_file(data: bytes) -> str | None:
    if _HTML.match(data):
        return None
    if data.startswith(b"\x1f\x8b"):
        try:
            data = zlib.decompressobj(31).decompress(data, 200_000)
        except zlib.error:
            return None
    return next((what for what, pattern in SECRET_FILES.items() if pattern.search(data[:200_000])), None)
