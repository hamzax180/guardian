"""Settings: /etc/guardian/guardian.toml, with secrets in /etc/guardian/secrets.env."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
from dataclasses import dataclass, field, fields
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 (Ubuntu 22.04)
    import tomli as tomllib

CONFIG_PATH = Path(os.environ.get("GUARDIAN_CONFIG", "/etc/guardian/guardian.toml"))
SECRETS_PATH = Path(os.environ.get("GUARDIAN_SECRETS", "/etc/guardian/secrets.env"))


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    # response
    auto_block: bool = True
    block_threshold: int = 100
    score_half_life: int = 600
    block_durations: list[int] = field(default_factory=lambda: [3600, 21600, 86400, 604800])
    never_block: list[str] = field(default_factory=list)
    # log sources; a path that does not exist yet is picked up when it appears
    access_logs: list[str] = field(default_factory=lambda: [
        "/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access*log", "/var/log/caddy/*.log"])
    modsec_logs: list[str] = field(default_factory=lambda: ["/var/log/guardian-waf/*.json", "/var/log/guardian-waf/*/*.json"])
    suricata_logs: list[str] = field(default_factory=lambda: ["/var/log/suricata/eve.json"])
    falco_logs: list[str] = field(default_factory=lambda: ["/var/log/falco/falco.json"])
    journal_ssh: bool = True
    crowdsec: bool = True
    docker: bool = True
    # traps; a port that a real service uses is skipped
    trap_ports: list[int] = field(default_factory=lambda: [23, 2323, 1433, 3389, 5555, 5900])
    decoy_files: list[str] = field(default_factory=lambda: ["/root/passwords-backup.txt"])
    # files that must survive: programs that scramble them in bulk are frozen
    protect_folders: list[str] = field(default_factory=lambda: [
        "/var/www", "/home", "/srv", "/opt", "/data", "/mnt", "/var/lib/docker/volumes", "/var/backups"])
    auto_freeze: bool = True
    # databases and other services
    database_logs: list[str] = field(default_factory=lambda: [
        "/var/log/postgresql/*.log", "/var/log/mysql/error.log", "/var/log/mariadb/*.log", "/var/log/mongodb/*.log"])
    database_copy_mb: int = 200
    service_logs: list[str] = field(default_factory=lambda: [
        "/var/log/vsftpd.log", "/var/log/proftpd/proftpd.log", "/var/log/exim4/mainlog"])
    # sign-ins that your own app writes down, see the README
    login_logs: list[str] = field(default_factory=lambda: ["/var/log/guardian-app/*.json"])
    # intruders
    watch_programs: bool = True
    auto_kill: bool = True
    auto_lockdown: bool = False
    lockdown_minutes: int = 60
    learn_traffic: bool = True
    # private web page, reachable only from the server itself; 0 turns it off
    dashboard_port: int = 8787
    # host checks
    watch_files: list[str] = field(default_factory=lambda: [
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
        "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys",
        "/home/*/.ssh/authorized_keys", "/etc/crontab", "/etc/cron.*/*", "/var/spool/cron/crontabs/*",
        "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/ld.so.preload", "/etc/pam.d/*"])
    web_roots: list[str] = field(default_factory=lambda: ["/var/www"])
    file_check_interval: int = 300
    daily_scan_hour: int = 3
    clamav_paths: list[str] = field(default_factory=lambda: ["/var/www", "/home", "/tmp", "/var/tmp", "/dev/shm"])
    # AI analyst
    ai_enabled: bool = True
    ai_model: str = "claude-opus-5-6"  # the name decides who is asked: claude-... or deepseek-...
    ai_effort: str = "medium"
    ai_max_per_hour: int = 10
    ai_max_per_day: int = 50
    ai_investigations_per_day: int = 10
    # the AI team, see team.py
    ai_team: bool = True
    ai_team_cases_per_day: int = 6
    ai_tokens_per_day: int = 1_500_000  # for everything the AI does; nothing is sent once it is used up
    ai_hunt_hours: int = 24  # how often it searches without an alarm; 0 turns that off
    ai_may_block: bool = False  # let it block, for a day, addresses that already attacked
    # your website's addresses, so leaked files and changed pages are looked for the way a visitor would
    websites: list[str] = field(default_factory=list)
    check_packages: bool = True
    # where your backups end up, so Guardian can tell you when they stop
    backup_files: list[str] = field(default_factory=list)
    backup_max_age_days: int = 2
    # a second machine that keeps a copy of every event, and a service that warns you when this server goes silent
    remote_log: str = ""
    heartbeat_url: str = ""
    # the website where you see all your servers together, see link.py; set by `guardian connect`
    site_url: str = ""
    site_actions: bool = False  # may its buttons block, unblock and lock down here?
    # messages
    notify_min_severity: str = "medium"
    notify_max_per_hour: int = 30
    daily_report_hour: int = 9
    # storage
    state_dir: str = "/var/lib/guardian"
    keep_days: int = 90
    # secrets, from the environment only
    telegram_token: str = ""
    telegram_chat: str = ""
    site_token: str = ""

    @property
    def ai_name(self) -> str:
        return "DeepSeek" if self.ai_model.startswith("deepseek") else "Claude"

    @property
    def ai_key_name(self) -> str:
        return "DEEPSEEK_API_KEY" if self.ai_name == "DeepSeek" else "ANTHROPIC_API_KEY"

    @property
    def db_path(self) -> Path:
        return Path(self.state_dir) / "guardian.db"

    @property
    def quarantine_dir(self) -> Path:
        return Path(self.state_dir) / "quarantine"

    def networks(self) -> list:
        return [ipaddress.ip_network(n, strict=False) for n in self.never_block]


SECRET_FIELDS = {"telegram_token": "TELEGRAM_BOT_TOKEN", "telegram_chat": "TELEGRAM_CHAT_ID", "site_token": "GUARDIAN_SITE_TOKEN"}


def _load_secrets(path: Path) -> None:
    """systemd loads this file itself; this covers running the CLI by hand."""
    try:
        text = path.read_text()
    except (FileNotFoundError, PermissionError):
        return
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def set_model(model: str, path: Path | None = None) -> None:
    set_line("ai_model", f'"{model}"', path)


def set_line(name: str, value: str, path: Path | None = None) -> None:
    """Change only one line in the settings file. Everything else, comments included, stays as it is."""
    path = path or CONFIG_PATH
    text = path.read_text() if path.exists() else ""
    line = f"{name} = {value}"
    changed, n = re.subn(rf"(?m)^[ \t]*{name}[ \t]*=.*$", lambda _: line, text, count=1)
    if not n:
        changed = f"{line}\n{text}"
    if changed != text:
        new = path.with_name(path.name + ".new")
        new.write_text(changed)
        if path.exists():
            shutil.copymode(path, new)
        os.replace(new, path)


def read_secrets(path: Path | None = None) -> dict[str, str]:
    path = path or SECRETS_PATH
    if not path.exists():
        return {}
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line and not line.startswith("#"))


def write_secrets(values: dict[str, str], path: Path | None = None) -> None:
    path = path or SECRETS_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.writelines(f"{k}={v}\n" for k, v in values.items() if v)
    os.chmod(path, 0o600)


def load(path: Path = CONFIG_PATH, secrets: Path = SECRETS_PATH) -> Config:
    raw = {}
    if path.exists():
        try:
            raw = tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{path}: {exc}") from exc
    known = {f.name: f for f in fields(Config) if f.name not in SECRET_FIELDS}
    unknown = sorted(set(raw) - set(known))
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(unknown)}")
    cfg = Config()
    for key, value in raw.items():
        default = getattr(cfg, key)
        if type(value) is not type(default):
            raise ConfigError(f"{path}: {key} must be a {type(default).__name__}")
        setattr(cfg, key, value)
    _load_secrets(secrets)
    for attr, env in SECRET_FIELDS.items():
        setattr(cfg, attr, os.environ.get(env, ""))
    try:
        cfg.networks()
    except ValueError as exc:
        raise ConfigError(f"{path}: never_block: {exc}") from exc
    if cfg.notify_min_severity not in ("low", "medium", "high", "critical"):
        raise ConfigError(f"{path}: notify_min_severity must be low, medium, high or critical")
    ports = [*cfg.trap_ports, cfg.dashboard_port]
    if not all(type(p) is int and 0 <= p <= 65535 for p in ports) or not 1 <= cfg.lockdown_minutes <= 1440:
        raise ConfigError(f"{path}: ports must be 0 to 65535, and lockdown_minutes 1 to 1440")
    if not all(isinstance(w, str) and w.startswith(("http://", "https://")) for w in cfg.websites):
        raise ConfigError(f"{path}: websites must be full addresses, such as https://example.com")
    if cfg.remote_log and not re.fullmatch(r"(?:tls|tcp|udp)://(?:[\w.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?", cfg.remote_log):
        raise ConfigError(f"{path}: remote_log must look like tls://logs.example.com:6514 (or tcp://, udp://)")
    if cfg.heartbeat_url and not cfg.heartbeat_url.startswith("https://"):
        raise ConfigError(f"{path}: heartbeat_url must start with https://")
    if cfg.site_url and not re.fullmatch(r"https?://[\w.-]+(?::\d{1,5})?", cfg.site_url):
        raise ConfigError(f"{path}: site_url must look like https://guardian.example.com")
    if cfg.backup_max_age_days < 1 or cfg.database_copy_mb < 1:
        raise ConfigError(f"{path}: backup_max_age_days and database_copy_mb must be positive")
    if min(cfg.ai_max_per_hour, cfg.ai_max_per_day, cfg.ai_investigations_per_day, cfg.ai_team_cases_per_day, cfg.ai_tokens_per_day, cfg.ai_hunt_hours) < 0:
        raise ConfigError(f"{path}: the AI limits cannot be negative")
    if cfg.block_threshold < 1 or cfg.score_half_life < 1 or not cfg.block_durations:
        raise ConfigError(f"{path}: block_threshold, score_half_life and block_durations must be positive")
    return cfg
