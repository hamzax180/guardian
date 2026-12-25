"""Signing up, signing in, and proving who you are."""
import logging
from smtplib import SMTPException

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, views as auth
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.mail import send_mail
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse, reverse_lazy
from django.views.decorators.http import require_POST

from .forms import SignInForm, SignUp
from .guard import failed, too_many, visitor
from .models import User
from .plans import BY_ID

log = logging.getLogger("portal.accounts")
LINK_LIFETIME = 86400
PRACTICE_CLIENT = "client@example.com"


def tell(user: User, subject: str, text: str) -> bool:
    try:
        send_mail(subject, text, None, [user.email])
    except (SMTPException, OSError) as exc:  # a mail service that is down must not break the page
        log.error("a mail could not be sent: %s", exc)
        return False
    return True


def notice(request, title: str, text: str, status: int = 200):
    return render(request, "portal/notice.html", {"title": title, "text": text}, status=status)


# --- a new account, and its email address ---
def signup(request):
    if request.user.is_authenticated:
        return redirect("servers")
    form = SignUp(request.POST or None)
    if request.method == "POST":
        key = f"signup:{visitor(request)}"
        if too_many(key, 20, 60):
            form.add_error(None, "Too many new accounts from this address. Try again in an hour.")
        elif form.is_valid():
            failed(key)
            user = User.objects.create_user(form.cleaned_data["email"], form.cleaned_data["password"])
            login(request, user)
            request.session["plan"] = request.GET.get("plan", "") if request.GET.get("plan") in BY_ID else ""
            _send_link(user)
            return redirect("confirm")
    return render(request, "portal/form.html", {"form": form, "title": "Create your account", "button": "Create account", "other": "signin",
                                                "text": "Then you confirm your email, choose a plan and connect your first server."})


def _link(user: User) -> str:
    return settings.SITE_URL + reverse("confirm_link", args=[signing.dumps({"user": user.pk, "email": user.email}, salt="confirm-email")])


def _send_link(user: User) -> bool:
    failed(f"mail:{user.pk}")
    return tell(user, "Confirm your email for Guardian", f"""Open this link within a day to confirm your email address:
{_link(user)}

Did you not create an account with Guardian? Then do nothing.
""")


@login_required
def confirm(request):
    if request.user.confirmed:
        return redirect("plans")
    if request.method == "POST":
        if too_many(f"mail:{request.user.pk}", 5, 60):
            messages.error(request, "That was the fifth mail in an hour. Look in your spam folder, or try again later.")
        elif _send_link(request.user):
            messages.success(request, "A new link is on its way.")
        else:
            messages.error(request, "The mail could not be sent. Try again in a few minutes.")
        return redirect("confirm")
    return render(request, "portal/confirm.html", {"link": _link(request.user) if settings.PRACTICE else ""})


def confirm_link(request, token):
    """Opening the link only shows a button: mail programs open links by themselves to check them."""
    try:
        about = signing.loads(token, salt="confirm-email", max_age=LINK_LIFETIME)
    except signing.BadSignature:
        return notice(request, "This link does not work", "It is older than a day, or a part is missing. Sign in to get a new one.", 400)
    if request.method != "POST":
        return render(request, "portal/confirm.html", {"address": about["email"]})
    User.objects.filter(pk=about["user"], email=about["email"]).update(confirmed=True)
    messages.success(request, "Your email address is confirmed.")
    if request.user.is_authenticated:
        plan = request.session.pop("plan", "")
        return redirect(reverse("plans") + (f"#{plan}" if plan else ""))
    return redirect("login")


# --- signing in ---
@require_POST
def practice_client(request):
    """One click instead of typing, to look around. Does not exist on a real website."""
    if not settings.PRACTICE:
        raise Http404
    user = User.objects.filter(email=PRACTICE_CLIENT).first() or User.objects.create_user(PRACTICE_CLIENT, None)
    User.objects.filter(pk=user.pk).update(confirmed=True)
    login(request, user)
    return redirect("servers")


class SignIn(auth.LoginView):
    template_name, form_class, redirect_authenticated_user = "portal/form.html", SignInForm, True
    extra_context = {"title": "Sign in", "button": "Sign in", "other": "signup"}

    def _keys(self) -> tuple[str, str]:
        return f"login:{visitor(self.request)}", f"login:{self.request.POST.get('username', '').lower()}"

    def post(self, request, *args, **kwargs):
        address, account = self._keys()
        if too_many(address, 10, 15) or too_many(account, 50, 15):
            return notice(request, "Too many tries", "Wait 15 minutes, then sign in again.", 429)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        failed(*self._keys())
        return super().form_invalid(form)


# --- passwords ---
class NewPassword(auth.PasswordChangeView):
    template_name, success_url = "portal/form.html", reverse_lazy("account")
    extra_context = {"title": "Change your password", "text": "Other devices are signed out.", "button": "Save it"}

    def form_valid(self, form):
        messages.success(self.request, "Your password is changed.")
        return super().form_valid(form)


class ForgottenPassword(auth.PasswordResetConfirmView):
    template_name, success_url = "portal/form.html", reverse_lazy("login")
    extra_context = {"title": "Choose a new password", "text": "At least 12 characters.", "button": "Save it"}

    def form_valid(self, form):
        reply = super().form_valid(form)
        User.objects.filter(pk=self.user.pk).update(confirmed=True)  # the link came by mail, so the address is theirs
        messages.success(self.request, "Your password is changed. Sign in with the new one.")
        return reply


def forgot_sent(request):
    return notice(request, "Look in your mailbox", "If there is an account with that email, a link is on its way. It works for one hour.")
