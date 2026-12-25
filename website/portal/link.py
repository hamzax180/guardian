"""The other end of Guardian's connection. Servers call these addresses; the website never calls a server.

What a server sends was partly written by attackers, and a server can itself be in the wrong hands. So everything is checked
and cut to size here, and pages only ever show it as text.
"""
import io
import ipaddress
import json
import tarfile
from datetime import datetime, timedelta, timezone as tz

from django.conf import settings
from django.db import transaction
from django.http import FileResponse, HttpResponse, JsonResponse
from django.template.loader import render_to_string
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from .guard import failed, too_many, visitor
from .models import COMMAND_LIFETIME, Command, Incident, JoinCode, Server, fingerprint

SEVERITIES = ("info", "low", "medium", "high", "critical")
PARTS = ("guardian", "deploy", "install.sh", "uninstall.sh", "README.md", "requirements.txt")
KEEP = timedelta(days=90)
LATEST = 4_000_000_000  # a time after this, in the year 2096, is nonsense and would break the pages


class Bad(ValueError):
    pass


def _read(request) -> dict:
    if len(request.body) > 400_000:
        raise Bad("too much at once")
    try:
        found = json.loads(request.body)
    except ValueError as exc:
        raise Bad("not JSON") from exc
    if not isinstance(found, dict):
        raise Bad("not an object")
    return found


def _text(value, limit: int) -> str:
    return "".join(c if c.isprintable() else " " for c in value)[:limit] if isinstance(value, str) else ""


def _number(value, top: int = 2**53) -> int:
    return max(0, min(int(value), top)) if type(value) in (int, float) and value == value and abs(value) != float("inf") else 0


def _address(value) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False)).removesuffix("/32").removesuffix("/128") if isinstance(value, str) else ""
    except ValueError:
        return ""


def _when(value):
    return datetime.fromtimestamp(min(max(_number(value), 1), LATEST), tz.utc)


def _list(value, limit: int) -> list:
    return value[:limit] if isinstance(value, list) else []


def in_plan(server: Server) -> bool:
    """The servers that were added first, as many as the plan covers."""
    earlier = Server.objects.filter(user=server.user_id, pk__lt=server.pk).count()
    return earlier < server.user.server_limit


def _no(status: int, text: str) -> JsonResponse:
    return JsonResponse({"error": text}, status=status)


@csrf_exempt
@require_POST
def join(request):
    who = f"join:{visitor(request)}"
    if too_many(who, 20, 60):
        return _no(429, "Too many tries. Wait an hour.")
    try:
        given = _read(request)
    except Bad as exc:
        return _no(400, str(exc))
    token = _text(given.get("token"), 100)
    if len(token) < 40:
        return _no(400, "The server has to bring its own key.")
    with transaction.atomic():
        code = JoinCode.objects.select_related("user").filter(code=fingerprint(_text(given.get("code"), 100)), server=None, expires__gt=timezone.now()).first()
        if not code:
            failed(who)
            return _no(403, "This code is wrong, was used before, or is older than an hour. Get a new one with Add server.")
        if Server.objects.filter(user=code.user).count() >= code.user.server_limit:
            return _no(402, "Your plan has no room for another server.")
        # the server made this key itself and only its fingerprint is kept, so a stolen database opens nothing
        server = Server.objects.create(user=code.user, name=code.name, token=fingerprint(token), host=_text(given.get("host"), 255),
                                       version=_text(given.get("version"), 20), may_act=given.get("may_act") is True)
        if not JoinCode.objects.filter(pk=code.pk, server=None).update(server=server):  # two at the same moment: the first one wins
            transaction.set_rollback(True)
            return _no(403, "This code was used a moment ago. Get a new one with Add server.")
    return JsonResponse({"name": server.name})


def _known(request) -> Server | None:
    given = request.headers.get("Authorization", "")
    if not given.startswith("Bearer ") or too_many(who := f"token:{visitor(request)}", 30, 10):
        return None
    server = Server.objects.select_related("user").filter(token=fingerprint(given[7:])).first()
    if not server:
        failed(who)
    return server


def _state(given: dict) -> dict:
    guards = given.get("guards") if isinstance(given.get("guards"), dict) else {}
    return {**{k: _number(given.get(k)) for k in ("attacks", "visits", "blocked", "lockdown_minutes")}, "lockdown_until": _number(given.get("lockdown_until"), LATEST),
            "auto_block": given.get("auto_block") is True, "guards": {_text(k, 60): _text(v, 80) for k, v in list(guards.items())[:30]},
            "exposed": [_number(p, 65535) for p in _list(given.get("exposed"), 30)],
            "blocks": [{"address": a, "until": _number(b.get("until"), LATEST), "why": _text(b.get("why"), 200)}
                       for b in _list(given.get("blocks"), 50) if isinstance(b, dict) and (a := _address(b.get("address")))]}


@csrf_exempt
@require_POST
def sync(request):
    server = _known(request)
    if not server:
        return _no(401, "This server is not connected any more. Connect it again with a new code.")
    if not in_plan(server):
        return _no(402, "The plan has ended or does not cover this server.")
    try:
        given = _read(request)
    except Bad as exc:
        return _no(400, str(exc))
    now = timezone.now()
    with transaction.atomic():
        for r in _list(given.get("incidents"), 100):
            if isinstance(r, dict) and r.get("severity") in SEVERITIES and _number(r.get("number")):
                Incident.objects.update_or_create(server=server, number=_number(r["number"]), defaults={
                    "title": _text(r.get("title"), 300), "severity": r["severity"], "address": _address(r.get("address")), "count": _number(r.get("count")) or 1,
                    "first": _when(r.get("first")), "last": _when(r.get("last")), "blocked": r.get("blocked") is True,
                    "got_in": _text(r.get("got_in"), 10), "summary": _text(r.get("summary"), 2000)})
        for d in _list(given.get("done"), 50):
            if isinstance(d, dict):
                Command.objects.filter(server=server, pk=_number(d.get("id")), finished=None).update(
                    finished=now, worked=d.get("worked") is True, result=_text(d.get("result"), 400))
        server.state, server.seen, server.may_act = _state(given), now, given.get("may_act") is True
        server.host, server.version = _text(given.get("host"), 255), _text(given.get("version"), 20)
        server.save(update_fields=["state", "seen", "may_act", "host", "version"])
        if server.pk % 50 == now.minute % 50:
            Incident.objects.filter(server=server, last__lt=now - KEEP).delete()
    asked = Command.objects.filter(server=server, finished=None, created__gt=now - COMMAND_LIFETIME).order_by("id")[:10] if server.may_act else []
    looking = server.watched and now - server.watched < timedelta(minutes=2)
    return JsonResponse({"wait": 5 if looking else 30, "commands": [{"id": c.pk, "do": c.what, "address": c.address} for c in asked]})


@csrf_exempt
@require_POST
def leave(request):
    server = _known(request)
    if not server:
        return _no(401, "This server is not connected.")
    server.delete()
    return JsonResponse({"gone": True})


# --- what a new server downloads ---
@require_GET
def script(request):
    return HttpResponse(render_to_string("portal/connect.sh", {"site": settings.LINK_URL}).replace("\r\n", "\n"), content_type="text/plain; charset=utf-8")


def _pack() -> bytes:
    def clean(info: tarfile.TarInfo):
        if "__pycache__" in info.name:
            return None
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        info.mode = 0o755 if info.isdir() or info.name.endswith(".sh") else 0o644
        return info

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for part in PARTS:
            tar.add(settings.AGENT_DIR / part, arcname=f"guardian-agent/{part}", filter=clean)
    return out.getvalue()


@require_GET
def package(request):
    ready = settings.DATA_DIR / "guardian.tar.gz"
    if settings.PRACTICE or not ready.exists():  # a new release is made by deleting this file
        ready.write_bytes(_pack())
    return FileResponse(open(ready, "rb"), content_type="application/gzip")
