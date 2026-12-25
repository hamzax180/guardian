"""Slows down guessing: of passwords, and of the codes that connect a server."""
from datetime import timedelta

from django.conf import settings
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
