"""Slows down guessing, and keeps accounts without a checked email address away from what matters."""
from datetime import timedelta
from functools import wraps

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect
from django.utils import timezone

from .models import Attempt


def visitor(request) -> str:
    if settings.BEHIND_PROXY:  # the last address is the one our own proxy added; the earlier ones can be made up
        return request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")[-1].strip()[:45] or "unknown"
    return request.META.get("REMOTE_ADDR", "unknown")


def too_many(key: str, limit: int, minutes: int) -> bool:
    return Attempt.objects.filter(key=key[:80], at__gt=timezone.now() - timedelta(minutes=minutes)).count() >= limit


def failed(*keys: str) -> None:
    Attempt.objects.filter(at__lt=timezone.now() - timedelta(days=1)).delete()
    Attempt.objects.bulk_create(Attempt(key=key[:80]) for key in keys)


def confirmed(view):
    """For pages that cost money or reach a server."""
    @login_required
    @wraps(view)
    def checked(request, *args, **kwargs):
        if not request.user.confirmed:
            messages.error(request, "Confirm your email address first.")
            return redirect("confirm")
        return view(request, *args, **kwargs)
    return checked
