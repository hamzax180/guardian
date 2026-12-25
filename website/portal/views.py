import ipaddress
from datetime import datetime, timedelta, timezone as tz

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, views as auth
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_POST

from .forms import AddServer, SignInForm, SignUp
from .guard import failed, too_many, visitor
from .link import in_plan
from .models import Command, JoinCode, Server, User
from .plans import BY_ID, PLANS

# What the homepage claims. Every line is something the agent does today; see "What protects what" in Guardian's README.
# True: it acts by itself. False: it tells the owner.
POSTS = [
    {"name": "At your website", "rows": [
        ("SQL injection, script injection, break-in attempts", "Refused, and the address is blocked", True),
        ("Attack tools and scanners", "Blocked at once", True),
        ("Backdoors, defaced pages, card stealers", "You are told as soon as the file appears", False),
        ("Passwords and keys that visitors can download", "Checked every hour, you are told", False)]},
    {"name": "At the door", "rows": [
        ("Password guessing on SSH, mail, FTP and databases", "The address is blocked", True),
        ("Slow guessing, spread over many addresses", "All of them are blocked", True),
        ("Port scanners", "One touch of a fake service and they are blocked", True),
        ("Addresses that attacked other servers", "Blocked before they try", True)]},
    {"name": "Inside the server", "rows": [
        ("Someone with remote control", "Ended within seconds", True),
        ("Ransomware", "Frozen after about 10 files", True),
        ("Crypto miners and strange programs", "You get a stop button", False),
        ("Rootkits and malware", "Searched for daily, you are told", False)]},
    {"name": "At your data", "rows": [
        ("A stranger copying a database", "Blocked once it passes 50 MB", True),
        ("Backups that stopped or cannot be read", "You are told the same day", False),
        ("Far more data leaving than normal", "You are told", False),
        ("Changed passwords, SSH keys and sudo rights", "You are told", False)]},
]


def everywhere(request) -> dict:
    return {"practice": settings.PRACTICE}


def _plans(request) -> dict:
    return {"plans": PLANS, "sign": settings.CURRENCY_SIGN, "current": request.user.subscription if request.user.is_authenticated else None}


def home(request):
    return render(request, "portal/home.html", {"posts": POSTS, **_plans(request)})


def plans(request):
    return render(request, "portal/plans.html", _plans(request))


# --- accounts ---
def signup(request):
    if request.user.is_authenticated:
        return redirect("servers")
    wanted = request.GET.get("plan", "")
    form = SignUp(request.POST or None)
    if request.method == "POST":
        key = f"signup:{visitor(request)}"
        if too_many(key, 20, 60):
            form.add_error(None, "Too many new accounts from this address. Try again in an hour.")
        elif form.is_valid():
            failed(key)
            login(request, User.objects.create_user(form.cleaned_data["email"], form.cleaned_data["password"]))
            return redirect(reverse("plans") + (f"#{wanted}" if wanted in BY_ID else ""))
    return render(request, "portal/form.html", {"form": form, "title": "Create your account", "button": "Create account", "other": "signin",
                                                "text": "Then you choose a plan and connect your first server."})


@require_POST
def practice_client(request):
    """One click instead of typing, to look around. Does not exist on a real website."""
    if not settings.PRACTICE:
        raise Http404
    login(request, User.objects.filter(email="client@example.com").first() or User.objects.create_user("client@example.com", None))
    return redirect("servers")


class SignIn(auth.LoginView):
    template_name, form_class, redirect_authenticated_user = "portal/form.html", SignInForm, True
    extra_context = {"title": "Sign in", "button": "Sign in", "other": "signup"}

    def _keys(self) -> tuple[str, str]:
        return f"login:{visitor(self.request)}", f"login:{self.request.POST.get('username', '').lower()}"

    def post(self, request, *args, **kwargs):
        address, account = self._keys()
        if too_many(address, 10, 15) or too_many(account, 50, 15):
            return render(request, "portal/notice.html", {"title": "Too many tries", "text": "Wait 15 minutes, then sign in again."}, status=429)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        failed(*self._keys())
        return super().form_invalid(form)


class NewPassword(auth.PasswordChangeView):
    template_name, success_url = "portal/form.html", reverse_lazy("account")
    extra_context = {"title": "Change your password", "text": "Other devices are signed out.", "button": "Save it"}

    def form_valid(self, form):
        messages.success(self.request, "Your password is changed.")
        return super().form_valid(form)


def forgot_sent(request):
    return render(request, "portal/notice.html", {"title": "Look in your mailbox", "text": "If there is an account with that email, a link is on its way. It works for one hour."})


@login_required
def account(request):
    return render(request, "portal/account.html", {**_plans(request), "used": request.user.servers.count(), "pays": bool(settings.STRIPE_SECRET_KEY)})


# --- servers ---
def _mine(request, number: int) -> Server:
    return get_object_or_404(Server, pk=number, user=request.user)


@login_required
def servers(request):
    day = timezone.now() - timedelta(days=1)
    found = list(request.user.servers.order_by("pk").annotate(
        serious=Count("incidents", filter=Q(incidents__last__gt=day, incidents__severity__in=("high", "critical")))))
    for s in found:
        s.covered = in_plan(s)
        s.newest = s.incidents.first()
        s.watched = timezone.now()
    Server.objects.bulk_update(found, ["watched"])
    current = request.user.subscription
    return render(request, "portal/servers.html", {"servers": found, "current": current, "room": request.user.server_limit - len(found)})


@login_required
def add_server(request):
    current, have = request.user.subscription, request.user.servers.count()
    if not (current and current.active):
        messages.error(request, "Choose a plan first. Then you can add a server.")
        return redirect("plans")
    if have >= current.plan_info.servers:
        messages.error(request, f"{current.plan_info.name} covers {current.plan_info.servers} and you use them all. Change your plan to add more.")
        return redirect("plans")
    form = AddServer(request.POST or None)
    if request.method == "POST" and form.is_valid():
        JoinCode.objects.filter(user=request.user, expires__lt=timezone.now()).delete()
        secret, code = JoinCode.make(request.user, form.cleaned_data["name"], form.cleaned_data["may_act"])
        extra = " --allow-actions" if code.may_act else ""
        return render(request, "portal/connect.html", {
            "code": code, "new": f"curl -fsSL {settings.LINK_URL}/connect.sh | sudo bash -s -- {secret}{extra}",
            "existing": f"sudo guardian connect {secret} --site {settings.LINK_URL}{extra}"})
    return render(request, "portal/form.html", {"form": form, "title": "Add a server", "button": "Get the install line",
                                                "text": "You need a server with Ubuntu 22.04 or newer, or Debian 12 or newer."})


@login_required
def joined(request, number):
    """The page with the install line asks this until the server has called."""
    code = get_object_or_404(JoinCode, pk=number, user=request.user)
    return JsonResponse({"at": reverse("server", args=[code.server_id]) if code.server_id else None, "expired": code.expires < timezone.now()})


def _about(request, number: int) -> dict:
    server = _mine(request, number)
    Server.objects.filter(pk=server.pk).update(watched=timezone.now())
    day, state = timezone.now() - timedelta(days=1), server.state
    blocks = [{**b, "until": datetime.fromtimestamp(b["until"], tz.utc)} for b in state.get("blocks", [])]
    return {"server": server, "covered": in_plan(server), "blocks": blocks, "guards": sorted(state.get("guards", {}).items()),
            "serious": server.incidents.filter(last__gt=day, severity__in=("high", "critical")).count(),
            "incidents": server.incidents.all()[:40], "commands": server.commands.all()[:8], "blocked_keys": {b["address"] for b in blocks}}


@login_required
def server(request, number):
    return render(request, "portal/server.html", _about(request, number))


@login_required
def server_live(request, number):
    return render(request, "portal/server_live.html", _about(request, number))


@login_required
@require_POST
def do(request, number):
    """Writes the wish down. The server fetches it, checks it again by its own rules, and reports back."""
    server, what = _mine(request, number), request.POST.get("what")
    if what not in ("block", "unblock", "lockdown", "unlock"):
        raise Http404
    address = ""
    if what in ("block", "unblock"):
        try:
            net = ipaddress.ip_network(request.POST.get("address", "").strip(), strict=False)
            if net.num_addresses > 1 and not (net.version == 6 and net.prefixlen == 64):
                raise ValueError
            address = str(net).removesuffix("/32").removesuffix("/128")
        except ValueError:
            messages.error(request, "That is not an internet address. It should look like 203.0.113.7.")
            return redirect("server", number)
    if not server.may_act:
        messages.error(request, "This server does not take requests from the website.")
    elif not in_plan(server):
        messages.error(request, "Your plan does not cover this server.")
    elif not server.live:
        messages.error(request, "This server is not answering, so nothing was asked. A request that arrives late could do harm.")
    else:
        Command.objects.create(server=server, what=what, address=address)
        messages.success(request, "Asked. The server picks it up within half a minute, and the answer appears under Requests.")
    return redirect("server", number)


@login_required
def remove(request, number):
    server = _mine(request, number)
    if request.method != "POST":
        return render(request, "portal/remove.html", {"server": server})
    name = server.name
    server.delete()
    messages.success(request, f"{name} is no longer connected, and what it sent is deleted. Guardian keeps protecting it.")
    return redirect("servers")

