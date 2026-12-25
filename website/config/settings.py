"""Settings of the website. Everything secret or different per machine comes from the environment, see README.md."""
import os
import sys
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent
AGENT_DIR = BASE_DIR.parent  # Guardian itself: the homepage shows its robot, and clients download it from here


def need(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise ImproperlyConfigured(f"Set {name} before you start the website. See website/README.md.")
    return value


# Practice mode is for your own computer: no real payments, no encryption. It has to be switched on by hand.
PRACTICE = os.environ.get("SITE_PRACTICE") == "1"
DEBUG = PRACTICE and os.environ.get("SITE_DEBUG") == "1"
SECRET_KEY = "practice-only-never-used-on-a-real-website" if PRACTICE else need("SITE_SECRET_KEY")
SITE_URL = (os.environ.get("SITE_URL", "http://127.0.0.1:8000") if PRACTICE else need("SITE_URL")).rstrip("/")
if not PRACTICE and not SITE_URL.startswith("https://"):
    raise ImproperlyConfigured("SITE_URL must start with https://, because servers send their data to it.")
# where servers find this website; only different from SITE_URL when you try it with containers
LINK_URL = os.environ.get("SITE_LINK_URL", SITE_URL).rstrip("/") if PRACTICE else SITE_URL
ALLOWED_HOSTS = [h for h in os.environ.get("SITE_HOSTS", "").split(",") if h] or [SITE_URL.split("//")[1].split(":")[0]]
CSRF_TRUSTED_ORIGINS = [SITE_URL]

INSTALLED_APPS = [
    "django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions", "django.contrib.messages",
    "django.contrib.staticfiles", "portal",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "portal.middleware.SecondStep",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "portal.middleware.PageRules",
]
ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request", "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages", "portal.views.everywhere"]},
}]

DATA_DIR = Path(os.environ.get("SITE_DATA", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DATABASES = {"default": {
    "ENGINE": "django.db.backends.sqlite3", "NAME": DATA_DIR / "website.db",
    "OPTIONS": {"timeout": 20, "transaction_mode": "IMMEDIATE", "init_command": "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"},
}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_USER_MODEL = "portal.User"
if PRACTICE and sys.argv[1:2] == ["test"]:  # safe password storage is slow on purpose, and tests make many accounts
    PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
AUTH_PASSWORD_VALIDATORS = [{"NAME": f"django.contrib.auth.password_validation.{name}"} for name in (
    "UserAttributeSimilarityValidator", "CommonPasswordValidator", "NumericPasswordValidator")] + [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}}]
LOGIN_URL, LOGIN_REDIRECT_URL, LOGOUT_REDIRECT_URL = "/login", "/servers", "/"
PASSWORD_RESET_TIMEOUT = 3600

SESSION_COOKIE_AGE = 14 * 86400
SESSION_COOKIE_HTTPONLY = CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = SECURE_SSL_REDIRECT = not PRACTICE
SECURE_HSTS_SECONDS = 0 if PRACTICE else 31536000
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
# Only when your own proxy sets this header and removes one that a visitor sent. Then visitors' addresses are right too.
BEHIND_PROXY = os.environ.get("SITE_BEHIND_PROXY") == "1"
if BEHIND_PROXY:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
DATA_UPLOAD_MAX_MEMORY_SIZE = 512_000

STATIC_URL = "/static/"
STATIC_ROOT = DATA_DIR / "static"
STATICFILES_DIRS = [("agent", AGENT_DIR / "guardian" / "web")]
STORAGES = {"default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
            "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage" if PRACTICE
                            else "whitenoise.storage.CompressedManifestStaticFilesStorage"}}

EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend" if PRACTICE else "django.core.mail.backends.smtp.EmailBackend"
EMAIL_HOST, EMAIL_PORT = os.environ.get("MAIL_HOST", "localhost"), int(os.environ.get("MAIL_PORT", "587"))
EMAIL_HOST_USER, EMAIL_HOST_PASSWORD = os.environ.get("MAIL_USER", ""), os.environ.get("MAIL_PASSWORD", "")
EMAIL_USE_TLS = True
DEFAULT_FROM_EMAIL = os.environ.get("MAIL_FROM", "guardian@localhost")

# Payments. Without a key the plans can only be tried in practice mode.
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
CURRENCY, CURRENCY_SIGN = os.environ.get("SITE_CURRENCY", "usd"), os.environ.get("SITE_CURRENCY_SIGN", "$")

LANGUAGE_CODE, TIME_ZONE, USE_I18N, USE_TZ = "en-us", "UTC", False, True
