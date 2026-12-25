"""Two-step login: six digits from an app on the owner's phone (RFC 6238), or a backup code that works once.

The database holds only a random seed. The real secret is made from that seed and SITE_SECRET_KEY together, so a stolen
database cannot make codes. The other side of that: with a new SITE_SECRET_KEY, no app and no backup code fits any more.
"""
import base64
import re
import secrets
import time

import pyotp
import segno
from django.db import transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac

from .guard import failed, too_many
from .models import BackupCode, User

BACKUP_CODES = 10
LIMITS = ((5, 15), (20, 1440))  # wrong codes, minutes


def new_seed() -> str:
    return secrets.token_urlsafe(24)


def secret(seed: str) -> str:
    return base64.b32encode(salted_hmac("two-step", seed, algorithm="sha256").digest()[:20]).decode()


def _now() -> int:
    return int(time.time()) // 30


def matches(key: str, code: str, after: int = 0) -> int | None:
    """Which half minute this code belongs to. One before and one after count too, because phone clocks are never exact."""
    for step in (_now(), _now() - 1, _now() + 1):
        if step > after and constant_time_compare(pyotp.HOTP(key).at(step), code):
            return step
    return None


def example(seed: str, after: int = 0) -> str:
    """What the app would show now. Only for the practice client, who has no phone."""
    return pyotp.HOTP(secret(seed)).at(max(_now(), after + 1))


def app_link(user: User, seed: str) -> str:
    return pyotp.TOTP(secret(seed)).provisioning_uri(user.email, issuer_name="Guardian")


def picture(user: User, seed: str) -> str:
    return segno.make(app_link(user, seed), error="m").svg_data_uri(scale=5, border=3, light="#fff")


def _fingerprint(code: str) -> str:
    return salted_hmac("backup-code", code, algorithm="sha256").hexdigest()


def new_backup_codes(user: User) -> list[str]:
    codes = [f"{secrets.randbelow(10**10):010}" for _ in range(BACKUP_CODES)]
    with transaction.atomic():
        BackupCode.objects.filter(user=user).delete()
        BackupCode.objects.bulk_create(BackupCode(user=user, code=_fingerprint(c)) for c in codes)
    return [f"{c[:5]}-{c[5:]}" for c in codes]


def turn_on(user: User, seed: str, step: int) -> list[str]:
    user.two_step_seed, user.two_step_since, user.two_step_last = seed, timezone.now(), step
    user.save(update_fields=["two_step_seed", "two_step_since", "two_step_last"])
    return new_backup_codes(user)


def turn_off(user: User) -> None:
    user.two_step_seed, user.two_step_since, user.two_step_last = "", None, 0
    user.save(update_fields=["two_step_seed", "two_step_since", "two_step_last"])
    BackupCode.objects.filter(user=user).delete()


def check(user: User, given: str) -> str:
    """Nothing when the code is right, otherwise what to tell the person. Each code works once, also when two tries come together."""
    code = re.sub(r"[\s-]", "", given)
    backup = not re.fullmatch(r"[0-9]{6}", code)
    key = f"{'backup' if backup else 'code'}:{user.pk}"
    if any(too_many(key, *limit) for limit in LIMITS):
        return "Too many wrong codes. Wait 15 minutes" + ("." if backup else ", or use a backup code.")
    if backup:
        right = BackupCode.objects.filter(user=user, code=_fingerprint(code)).delete()[0]
    else:
        step = matches(secret(user.two_step_seed), code, user.two_step_last)
        right = step and User.objects.filter(pk=user.pk, two_step_last__lt=step).update(two_step_last=step)
    if right:
        return ""
    failed(key)
    return "That code is not right, or it was used before. Wait for the next one in your app."
