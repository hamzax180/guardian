"""Plans and payment. Card details go to Stripe's own pages and never reach this website."""
import logging
from datetime import datetime, timedelta, timezone as tz

import stripe
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .guard import confirmed
from .models import Subscription, User
from .plans import BY_ID

log = logging.getLogger("portal.billing")


def client() -> stripe.StripeClient:
    return stripe.StripeClient(settings.STRIPE_SECRET_KEY)


def _plan(name: str):
    if name not in BY_ID:
        raise Http404
    return BY_ID[name]


def _too_small(request, plan) -> bool:
    have = request.user.servers.count()
    if have > plan.servers:
        messages.error(request, f"You have {have} servers connected and {plan.name} covers {plan.servers}. Remove some first.")
        return True
    return False


@confirmed
@require_POST
def choose(request, plan):
    plan, current = _plan(plan), request.user.subscription
    if _too_small(request, plan):
        return redirect("plans")
    if not settings.STRIPE_SECRET_KEY:
        if settings.PRACTICE:
            return redirect("practice", plan.id)
        messages.error(request, "Payments are not set up yet, so plans cannot be bought today.")
        return redirect("plans")
    if current and current.active and current.stripe_id:
        return redirect("billing")  # Stripe's own page changes the plan and works out the difference
    site = settings.SITE_URL
    about = {"user": str(request.user.pk), "plan": plan.id}
    order = {
        "mode": "subscription", "client_reference_id": str(request.user.pk), "metadata": about, "subscription_data": {"metadata": about},
        "line_items": [{"quantity": 1, "price_data": {"currency": settings.CURRENCY, "unit_amount": plan.price * 100, "recurring": {"interval": "month"},
                                                      "product_data": {"name": f"Guardian {plan.name}", "metadata": {"plan": plan.id}}}}],
        "success_url": site + reverse("billing_done"), "cancel_url": site + reverse("plans"),
        **({"customer": current.customer} if current and current.customer else {"customer_email": request.user.email})}
    try:
        return redirect(client().v1.checkout.sessions.create(params=order).url)
    except stripe.StripeError as exc:
        log.error("Stripe refused to start a payment: %s", exc)
        messages.error(request, "The payment page did not open. You have not been charged. Try again in a minute.")
        return redirect("plans")


@login_required
def done(request):
    """The plan starts when Stripe tells us so, not because somebody opened this page."""
    current = request.user.subscription
    messages.success(request, "Your plan is active. Now add your first server." if current and current.active
                     else "Thank you. Your plan starts as soon as the payment is confirmed, usually within a minute.")
    return redirect("servers")


@login_required
def manage(request):
    current = request.user.subscription
    if not (current and current.customer and settings.STRIPE_SECRET_KEY):
        return redirect("plans")
    try:
        page = client().v1.billing_portal.sessions.create(params={"customer": current.customer, "return_url": settings.SITE_URL + reverse("account")})
    except stripe.StripeError as exc:
        log.error("Stripe refused to open the billing page: %s", exc)
        messages.error(request, "The billing page did not open. Try again in a minute.")
        return redirect("account")
    return redirect(page.url)


def follow(subscription_id: str) -> None:
    """Ask Stripe how a subscription stands now. Its messages can arrive late or in the wrong order, so they only say where to look."""
    s = client().v1.subscriptions.retrieve(subscription_id).to_dict()
    about, items = s.get("metadata") or {}, (s.get("items") or {}).get("data") or [{}]
    user = User.objects.filter(pk=int(about.get("user") or 0)).first()
    if not user:
        return log.error("subscription %s belongs to nobody here", subscription_id)
    mine = Subscription.objects.filter(user=user).first() or Subscription(user=user)
    if mine.stripe_id not in ("", s["id"]) and mine.active and s["status"] not in ("active", "trialing"):
        return None  # an older one ended; the one in use stays
    paid = ((items[0].get("price") or {}).get("unit_amount") or 0) // 100
    plan = next((p for p in BY_ID.values() if p.price == paid), None)  # the client may have changed it on Stripe's page
    until = items[0].get("current_period_end") or s.get("current_period_end")
    mine.plan, mine.status, mine.customer, mine.stripe_id = plan.id if plan else about.get("plan", ""), s["status"], str(s["customer"]), s["id"]
    mine.renews, mine.ends, mine.practice = datetime.fromtimestamp(until, tz.utc) if until else None, bool(s.get("cancel_at_period_end") or s.get("cancel_at")), False
    mine.save()


@csrf_exempt
@require_POST
def webhook(request):
    if not (settings.STRIPE_SECRET_KEY and settings.STRIPE_WEBHOOK_SECRET):
        raise Http404
    try:
        event = client().construct_event(request.body, request.headers.get("Stripe-Signature", ""), settings.STRIPE_WEBHOOK_SECRET)
    except (ValueError, stripe.SignatureVerificationError):
        return HttpResponse(status=400)
    about = event.data.object.to_dict()
    name = about.get("id") if event.type.startswith("customer.subscription.") else about.get("subscription") if event.type == "checkout.session.completed" else None
    if name:
        follow(str(name))  # an error here gives Stripe a 500, and it tries again later
    return HttpResponse(status=204)


# --- practice mode: a plan without money, only on your own computer ---
def _practice_only() -> None:
    if not settings.PRACTICE or settings.STRIPE_SECRET_KEY:
        raise Http404


@confirmed
def practice(request, plan):
    _practice_only()
    plan = _plan(plan)
    if request.method != "POST":
        return render(request, "portal/practice.html", {"plan": plan, "sign": settings.CURRENCY_SIGN})
    if _too_small(request, plan):
        return redirect("plans")
    Subscription.objects.update_or_create(user=request.user, defaults={
        "plan": plan.id, "status": "active", "practice": True, "ends": False, "renews": timezone.now() + timedelta(days=30)})
    return redirect("billing_done")


@login_required
@require_POST
def cancel_practice(request):
    _practice_only()
    Subscription.objects.filter(user=request.user, practice=True).update(status="canceled")
    messages.success(request, "Your practice plan has ended. Connected servers keep protecting themselves.")
    return redirect("account")
