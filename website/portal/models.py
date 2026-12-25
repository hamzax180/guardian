import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager
from django.db import models
from django.utils import timezone

from .plans import BY_ID

CODE_LIFETIME = timedelta(hours=1)
COMMAND_LIFETIME = timedelta(minutes=10)  # a lockdown that arrives a day late would do harm


def fingerprint(secret: str) -> str:
    """What is stored instead of the secret. These are long and random, so one fast hash is enough."""
    return hashlib.sha256(secret.encode()).hexdigest()


class Users(BaseUserManager):
    def create_user(self, email: str, password: str):
        user = self.model(email=self.normalize_email(email).lower())
        user.set_password(password)
        user.save()
        return user

    def get_by_natural_key(self, email):
        return self.get(email=email.lower())


class User(AbstractBaseUser):
    email = models.EmailField(unique=True)
    created = models.DateTimeField(default=timezone.now)
    is_active = models.BooleanField(default=True)
    confirmed = models.BooleanField(default=False)  # the owner opened the link we mailed
    two_step_since = models.DateTimeField(null=True)  # empty: signing in takes only the password
    two_step_seed = models.CharField(max_length=64, blank=True)  # half of the secret, see twostep.py
    two_step_last = models.BigIntegerField(default=0)  # the last half minute a code was used for, so none works twice
    USERNAME_FIELD = EMAIL_FIELD = "email"
    objects = Users()

    @property
    def subscription(self):
        return Subscription.objects.filter(user=self).first()

    @property
    def server_limit(self) -> int:
        current = self.subscription
        return current.plan_info.servers if current and current.active else 0


class BackupCode(models.Model):
    """Signs in once when the phone is gone. Deleted when used."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, models.CASCADE, related_name="backup_codes")
    code = models.CharField(max_length=64)


class Subscription(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, models.CASCADE, related_name="paid")
    plan = models.CharField(max_length=20)
    status = models.CharField(max_length=30, default="none")  # Stripe's own words
    renews = models.DateTimeField(null=True)
    ends = models.BooleanField(default=False)  # cancelled, but paid for until `renews`
    practice = models.BooleanField(default=False)
    customer = models.CharField(max_length=100, blank=True, db_index=True)
    stripe_id = models.CharField(max_length=100, blank=True)

    @property
    def active(self) -> bool:
        # past_due: Stripe is still trying the card again, so the client keeps the website meanwhile
        return self.status in ("active", "trialing", "past_due") and self.plan in BY_ID

    @property
    def plan_info(self):
        return BY_ID.get(self.plan)


class JoinCode(models.Model):
    """Lets one new server connect, once. Only its fingerprint is kept."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, models.CASCADE)
    name = models.CharField(max_length=60)
    code = models.CharField(max_length=64, unique=True)
    may_act = models.BooleanField(default=False)
    expires = models.DateTimeField()
    server = models.ForeignKey("Server", models.CASCADE, null=True)

    @classmethod
    def make(cls, user, name: str, may_act: bool):
        secret = secrets.token_urlsafe(24)
        return secret, cls.objects.create(user=user, name=name, may_act=may_act, code=fingerprint(secret), expires=timezone.now() + CODE_LIFETIME)


class Server(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, models.CASCADE, related_name="servers")
    name = models.CharField(max_length=60)
    token = models.CharField(max_length=64, unique=True)
    host = models.CharField(max_length=255, blank=True)
    version = models.CharField(max_length=20, blank=True)
    may_act = models.BooleanField(default=False)  # what the server itself said; it decides, not this website
    joined = models.DateTimeField(default=timezone.now)
    seen = models.DateTimeField(null=True)
    watched = models.DateTimeField(null=True)  # when the owner last looked, so the server reports more often
    state = models.JSONField(default=dict)

    @property
    def live(self) -> bool:
        return bool(self.seen and timezone.now() - self.seen < timedelta(seconds=100))

    @property
    def locked(self) -> bool:
        return self.live and self.state.get("lockdown_until", 0) > timezone.now().timestamp()


class Incident(models.Model):
    server = models.ForeignKey(Server, models.CASCADE, related_name="incidents")
    number = models.BigIntegerField()  # its number on the server
    title = models.CharField(max_length=300)
    severity = models.CharField(max_length=10)
    address = models.CharField(max_length=45, blank=True)
    count = models.BigIntegerField(default=1)
    first = models.DateTimeField()
    last = models.DateTimeField(db_index=True)
    blocked = models.BooleanField(default=False)
    got_in = models.CharField(max_length=10, blank=True)
    summary = models.TextField(blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["server", "number"], name="one_row_per_incident")]
        ordering = ["-last"]


class Command(models.Model):
    """Something the owner asked for with a button. The server fetches it; nothing is ever pushed."""
    server = models.ForeignKey(Server, models.CASCADE, related_name="commands")
    what = models.CharField(max_length=20)
    address = models.CharField(max_length=45, blank=True)
    created = models.DateTimeField(default=timezone.now)
    finished = models.DateTimeField(null=True)
    worked = models.BooleanField(default=False)
    result = models.CharField(max_length=400, blank=True)

    class Meta:
        ordering = ["-id"]

    @property
    def waiting(self) -> bool:
        return not self.finished and timezone.now() - self.created < COMMAND_LIFETIME


class Attempt(models.Model):
    """Failed sign-ins and code tries, to slow down guessing."""
    key = models.CharField(max_length=80, db_index=True)
    at = models.DateTimeField(default=timezone.now, db_index=True)
