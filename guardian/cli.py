"""The `guardian` command."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import time

from . import __version__, backups, config, parsers
from .engine import Engine
from .events import Event, clean_ip, ip_key
from .firewall import Firewall, FirewallError, NullFirewall
from .store import Store


AI_KEYS = {"Claude": "ANTHROPIC_API_KEY", "DeepSeek": "DEEPSEEK_API_KEY"}
AI_MODELS = {"Claude": "claude-opus-5-6", "DeepSeek": "deepseek-v4-pro"}


def _when(ts: float) -> str:
    return time.strftime("%d %b %H:%M", time.localtime(ts))


def _engine(cfg) -> Engine:
    return Engine(cfg, Store(cfg.db_path), Firewall(), os.environ.get("GUARDIAN_BLOCK_PRIVATE") == "1")


def cmd_run(cfg, args) -> int:
    from .daemon import Daemon
    return Daemon(cfg, os.environ.get("GUARDIAN_BLOCK_PRIVATE") == "1").run()


def cmd_status(cfg, args) -> int:
    from .daemon import status_text
    print(status_text(cfg, Store(cfg.db_path)))
    return 0


def cmd_incidents(cfg, args) -> int:
    rows = Store(cfg.db_path).rows("SELECT * FROM incidents ORDER BY last DESC LIMIT ?", args.limit)
    for r in rows:
        print(f"{r['id']:>5}  {_when(r['last'])}  {r['severity']:<8}  {r['count']:>6}x  "
              f"{(r['ip'] or '-'):<39}  {'BLOCKED ' if r['blocked'] else ''}{r['title']}")
    if not rows:
        print("No incidents recorded.")
    return 0


def cmd_show(cfg, args) -> int:
    store = Store(cfg.db_path)
    r = store.row("SELECT * FROM incidents WHERE id=?", args.id)
    if not r:
        print(f"There is no incident {args.id}.", file=sys.stderr)
        return 1
    print(f"Incident {r['id']}: {r['title']}\nSeverity: {r['severity']}\nFrom: {r['ip'] or 'this server'}"
          f"{' (blocked)' if r['blocked'] else ''}\nSeen: {_when(r['first'])} to {_when(r['last'])}, {r['count']} events")
    if r["analysis"]:
        a = json.loads(r["analysis"])
        print(f"\nAI analysis ({a['verdict'].replace('_', ' ')}, got in: {a['got_in']}):\n{a['summary']}")
        for n, step in enumerate(a["next_steps"], 1):
            print(f"  {n}. {step}")
    for c in store.rows("SELECT id, state FROM cases WHERE incident=? ORDER BY id", args.id):
        print(f"\nThe AI team {'looked into this' if c['state'] == 'done' else 'could not finish this' if c['state'] == 'failed' else 'is working on this'}: "
              f"sudo guardian case {c['id']}")
    print()
    for e in store.rows("SELECT * FROM events WHERE incident=? ORDER BY id LIMIT 50", args.id):
        print(f"{_when(e['ts'])}  [{e['source']}] {e['title']}\n    {e['detail']}")
    return 0


def cmd_team(cfg, args) -> int:
    from .analyst import Analyst
    from .team import Team
    store = Store(cfg.db_path)
    model = Analyst(cfg, store).model
    team, used = Team(cfg, store, None, model), model.used_today()
    print(f"AI team: {team.problem() or 'ready'}. {team.cases_today()}/{cfg.ai_team_cases_per_day} cases in 24 hours, "
          f"{used['read'] + used['again'] + used['written']:,}/{cfg.ai_tokens_per_day:,} tokens today.\n")
    for r in store.rows("SELECT * FROM cases ORDER BY id DESC LIMIT 20"):
        trace = json.loads(r["trace"])
        result = trace.get("result") or {}
        end = {"queued": "waiting", "running": "working on it", "failed": f"failed: {trace.get('problem')}"}.get(
            r["state"], result.get("verdict", "").replace("_", " ") if result and trace.get("found") is not False else "nothing found")
        print(f"{r['id']:>5}  {_when(r['created'])}  {'hunt' if r['kind'] == 'hunt' else 'case'}  {r['title'][:70]:<70}  {end}")
    known = store.get("learned", [])
    if known:
        print("\nPatterns learned from attacks (sudo guardian forget N removes one):")
        for k in known:
            print(f"{k['id']:>5}  {k['name']}: {' + '.join(k['contains'])}")
    return 0


def cmd_case(cfg, args) -> int:
    from .team import MEMBERS
    store = Store(cfg.db_path)
    r = store.row("SELECT * FROM cases WHERE id=?", args.id)
    if not r:
        print(f"There is no case {args.id}.", file=sys.stderr)
        return 1
    trace = json.loads(r["trace"])
    print(f"Case {r['id']}: {r['title']}\nState: {r['state']}{': ' + trace['problem'] if trace.get('problem') else ''}"
          + (f"\nIncident: {r['incident']}" if r["incident"] else ""))
    for name, m in trace.get("members", {}).items():
        report = m.get("report") or {}
        print(f"\n{MEMBERS[name][0]} ({m['state']}{', ' + m['problem'] if m.get('problem') else ''})")
        for step in m["steps"]:
            print(f"  - {step['what']}: {step['result']}")
        for text in (report.get("answer"), report.get("conclusion"), report.get("not_checked") and f"Not checked: {report['not_checked']}"):
            if text:
                print(f"  {text}")
        for o in report.get("objections", []):
            print(f"  Objection to the {MEMBERS[o['about']][0]} ({o['weight']}): {o['problem']}")
    result = trace.get("result")
    if result:
        print(f"\nDecision: {result['verdict'].replace('_', ' ')}, got in: {result['got_in']}, sure: {result['sure']}\n{result['summary']}")
        for t in result["timeline"]:
            print(f"  {t['when']}  {t['what']}")
        for n, step in enumerate(result["next_steps"], 1):
            print(f"  {n}. {step}")
        for a in result["actions"]:
            print(f"  Recommended: {a['what']} - {a['why']}")
        p = result["pattern"]
        if p:
            print(f"  Pattern: {' + '.join(p['contains'])}. In your logs it matches {p['attackers']} attackers and {p['innocent']} other visitors."
                  + (f" To use it: sudo guardian learn {r['id']}" if p["good"] else " Not good enough to use."))
    return 0


def cmd_hunt(cfg, args) -> int:
    from .analyst import Analyst
    from .team import Team
    store = Store(cfg.db_path)
    team = Team(cfg, store, None, Analyst(cfg, store).model)
    if team.problem():
        print(f"The AI team is not available: {team.problem()}.", file=sys.stderr)
        return 1
    number = team.hunt(args.topic)
    print(f"The hunter starts in a moment. See what it finds with: sudo guardian case {number}" if number else "The hunter is already searching.")
    return 0


def cmd_opinion(cfg, args) -> int:
    from .team import set_opinion
    if not set_opinion(Store(cfg.db_path), args.id, args.answer == "right", " ".join(args.why)):
        print(f"There is no finished case {args.id}.", file=sys.stderr)
        return 1
    print("Thanks. The team will keep that in mind.")
    return 0


def cmd_learn(cfg, args) -> int:
    from . import learned
    store = Store(cfg.db_path)
    r = store.row("SELECT trace FROM cases WHERE id=? AND state='done'", args.id)
    pattern = ((json.loads(r["trace"]).get("result") or {}).get("pattern") if r else None) or {}
    if not pattern.get("good"):
        print(f"Case {args.id} has no tested pattern.", file=sys.stderr)
        return 1
    print(f"Guardian recognises this attack from now on. To undo: sudo guardian forget {learned.add(store, pattern)}")
    return 0


def cmd_forget(cfg, args) -> int:
    from . import learned
    found = learned.forget(Store(cfg.db_path), args.id)
    print("The pattern is no longer used." if found else f"There is no pattern {args.id}.")
    return int(not found)


def cmd_blocked(cfg, args) -> int:
    blocks = Store(cfg.db_path).active_blocks()
    for b in blocks:
        print(f"{b['key']:<43} until {_when(b['expires'])}  ({b['by']}) {b['reason']}")
    print(f"{len(blocks)} blocked")
    return 0


def _ip(text: str) -> str:
    ip = clean_ip(text)
    if not ip:
        raise argparse.ArgumentTypeError(f"{text} is not an IP address")
    return ip


def _port(text: str) -> int:
    if not text.isdecimal() or not 0 < int(text) < 65536:
        raise argparse.ArgumentTypeError(f"{text} is not a port number")
    return int(text)


def cmd_block(cfg, args) -> int:
    if _engine(cfg).block(args.ip, "blocked by hand", by="owner", seconds=int(args.hours * 3600)):
        print(f"{ip_key(args.ip)} is blocked for {args.hours:g} hours.")
        return 0
    print(f"{args.ip} was not blocked: it is on the never-block list, or the firewall refused.", file=sys.stderr)
    return 1


def cmd_unblock(cfg, args) -> int:
    was = _engine(cfg).unblock(args.ip)
    print(f"{ip_key(args.ip)} is unblocked." if was else f"{ip_key(args.ip)} was not blocked by Guardian.")
    return 0


def cmd_close_port(cfg, args) -> int:
    if args.port == 22 and not cfg.never_block:
        print("Not closing port 22: no address is on never_block, so you would lock yourself out.", file=sys.stderr)
        return 1
    _engine(cfg).close_port(args.port)
    print(f"Port {args.port} is closed to the outside. To undo: sudo guardian open-port {args.port}")
    return 0


def cmd_open_port(cfg, args) -> int:
    was = _engine(cfg).open_port(args.port)
    print(f"Port {args.port} is open again." if was else f"Guardian had not closed port {args.port}.")
    return 0


def cmd_lockdown(cfg, args) -> int:
    minutes = args.minutes or cfg.lockdown_minutes
    if not 1 <= minutes <= 1440:
        print("Choose 1 to 1440 minutes.", file=sys.stderr)
        return 1
    _engine(cfg).lockdown(minutes * 60)
    print(f"Locked down for {minutes} minutes. Visitors cannot connect. To end it sooner: sudo guardian unlock")
    if not cfg.never_block:
        print("No address is on never_block, so you cannot open a new SSH connection until it ends. Keep this one open.")
    return 0


def cmd_unlock(cfg, args) -> int:
    _engine(cfg).unlock()
    print("The lockdown has ended.")
    return 0


def cmd_ask(cfg, args) -> int:
    from .analyst import Analyst
    from .containers import Docker
    analyst = Analyst(cfg, Store(cfg.db_path), Docker(cfg.docker))
    if analyst.client:
        print("Looking into it...")
    print(analyst.question(" ".join(args.question)))
    return int(bool(analyst.problem))


def cmd_dashboard(cfg, args) -> int:
    from .dashboard import token
    if not cfg.dashboard_port:
        print("The dashboard is turned off (dashboard_port = 0 in guardian.toml).", file=sys.stderr)
        return 1
    port, user = cfg.dashboard_port, os.environ.get("SUDO_USER") or "root"
    print("The dashboard can only be reached from this server, so open a tunnel to it first.\n\n"
          f"1. On your own computer, run this and leave it open:\n\n   ssh -L {port}:127.0.0.1:{port} {user}@YOUR_SERVER_IP\n\n"
          f"2. Then open this link in your browser. Anyone with it can use the dashboard, so do not share it:\n\n"
          f"   http://127.0.0.1:{port}/#{token(cfg)}\n")
    return 0


def cmd_remove_decoys(cfg, args) -> int:
    from .traps import remove_decoys
    for path in remove_decoys(Store(cfg.db_path)):
        print(f"Removed {path}")
    return 0


def cmd_mute(cfg, args) -> int:
    store = Store(cfg.db_path)
    row = store.row("SELECT key, title FROM incidents WHERE id=?", args.id)
    if not row:
        print(f"There is no incident {args.id}.", file=sys.stderr)
        return 1
    on = args.command == "mute"
    store.mute(row["key"], on)
    print(f"{'No longer reporting' if on else 'Reporting again'}: {row['title']}")
    return 0


def cmd_scan(cfg, args) -> int:
    """The service does the scanning, so Falco can tell it apart from an intruder reading the same files."""
    store = Store(cfg.db_path)
    if time.time() - store.get("heartbeat", 0) > 60:
        print("The Guardian service is not running. Start it with: sudo systemctl start guardian", file=sys.stderr)
        return 1
    began = time.time()
    store.set("scan_now", True)
    print("Scanning. The first run can take a long time; Ctrl+C stops waiting, not the scan.")
    while (store.get("scans") or {"at": 0})["at"] < began:
        time.sleep(2)
    for name, result in store.get("scans")["results"].items():
        print(f"{name}: {result}")
    return 0


def _telegram_chat(token: str) -> str:
    """Find the chat to use: the first person who messages the bot."""
    from .notify import Telegram
    bot = Telegram(config.Config(telegram_token=token, telegram_chat="?"))
    name = bot.call("getMe", {})["username"]
    code = f"{secrets.randbelow(9000) + 1000}"
    print(f"Open https://t.me/{name} in Telegram, press Start, then send this number: {code}")
    offset, deadline = 0, time.time() + 300
    while time.time() < deadline:
        for update in bot.call("getUpdates", {"offset": offset, "timeout": 25}, wait=40):
            offset = update["update_id"] + 1
            message = update.get("message") or {}
            if message.get("text", "").strip() == code:
                bot.call("getUpdates", {"offset": offset, "timeout": 0})
                return str(message["chat"]["id"])
    raise OSError("no message arrived within 5 minutes; run this again")


def cmd_setup(cfg, args) -> int:
    """Ask for the Telegram and AI keys and store them where only root can read them."""
    values = config.read_secrets()
    print("Press Enter to keep what is already set, or to skip.\n")
    print("1. Telegram: message @BotFather, send /newbot, and copy the token it gives you.")
    token = getpass.getpass("   Bot token (hidden): ").strip()
    if token:
        values["TELEGRAM_CHAT_ID"] = _telegram_chat(token)
        values["TELEGRAM_BOT_TOKEN"] = token
        print("   Connected.")
    print(f"\n2. The AI that explains attacks. Now: {cfg.ai_name}. It is billed by usage.\n"
          "   1 = Claude: create a key at https://platform.claude.com\n"
          "   2 = DeepSeek: create a key at https://platform.deepseek.com. DeepSeek stores data in China.\n"
          "   Log excerpts are sent to the one you choose, and only to that one.")
    choice = input("   1 or 2: ").strip()
    while choice not in ("", "1", "2"):
        choice = input("   Type 1 or 2, or press Enter to keep it: ").strip()
    chosen = {"1": "Claude", "2": "DeepSeek"}.get(choice, cfg.ai_name)
    name = AI_KEYS[chosen]
    key = getpass.getpass(f"   {chosen} API key (hidden): ").strip()
    if key:
        values[name] = key
    switch = chosen != cfg.ai_name and bool(values.get(name))
    if chosen != cfg.ai_name:
        print(f"   {chosen} will be used from now on." if switch else f"   There is no {chosen} key, so {cfg.ai_name} stays in use.")
    config.write_secrets(values)
    if switch:
        config.set_model(AI_MODELS[chosen])
    subprocess.run(["systemctl", "restart", "guardian"], check=False)
    print("\nSaved. Sending a test alert...")
    os.environ.update(values)
    return cmd_test(config.load(), args)


def cmd_connect(cfg, args) -> int:
    """Join the website where the owner sees all servers together. This server calls it; it cannot call this server."""
    from .link import SiteError, join
    site = args.site.rstrip("/")
    if cfg.site_token and not args.again:
        print(f"This server is already connected to {cfg.site_url}. To move it, run: sudo guardian disconnect", file=sys.stderr)
        return 1
    try:
        name, token = join(site, args.code, args.allow_actions)
    except SiteError as exc:
        print(f"Not connected. {exc}", file=sys.stderr)
        return 1
    config.write_secrets({**config.read_secrets(), "GUARDIAN_SITE_TOKEN": token})
    config.set_line("site_url", f'"{site}"')
    config.set_line("site_actions", "true" if args.allow_actions else "false")
    subprocess.run(["systemctl", "restart", "guardian"], check=False)
    print(f"Connected as {name}. The website can " + ("look, block, unblock and lock down. To let it only look, set site_actions = false in "
          f"{config.CONFIG_PATH} and restart Guardian." if args.allow_actions else "only look.") + "\nTo end the connection: sudo guardian disconnect")
    return 0


def cmd_disconnect(cfg, args) -> int:
    from .link import SiteError, leave
    if not cfg.site_token:
        print("This server is not connected to a website.")
        return 0
    try:
        leave(cfg)
        told = "The website forgot this server and what it sent."
    except SiteError as exc:
        told = f"The website could not be told ({exc}), so remove the server there too."
    config.write_secrets({k: v for k, v in config.read_secrets().items() if k != "GUARDIAN_SITE_TOKEN"})
    config.set_line("site_url", '""')
    config.set_line("site_actions", "false")
    Store(cfg.db_path).set("site_problem", "")
    subprocess.run(["systemctl", "restart", "guardian"], check=False)
    print(f"Disconnected. {told} Guardian keeps protecting this server.")
    return 0


def cmd_replay(cfg, args) -> int:
    """Run an old access log through the rules. Blocks nothing and sends nothing."""
    cfg.never_block = []
    engine = Engine(cfg, Store(":memory:"), NullFirewall(), block_private=True, own=[])
    access, lines, flagged = parsers.AccessLog(), 0, 0
    with open(args.file, encoding="utf-8", errors="replace") as f:
        for line in f:
            lines += 1
            for event in access.parse(line):
                flagged += 1
                event.ts = time.time()
                engine.process(event)
                if args.verbose:
                    print(f"{event.ip:<20} {event.kind:<10} {event.score:>4}  {event.detail.get('request', '')[:150]}")
    print(f"{lines} lines, {flagged} suspicious, {len(engine.firewall.blocked)} addresses would be blocked")
    for r in engine.store.rows("SELECT * FROM incidents ORDER BY count DESC LIMIT 20"):
        print(f"  {r['ip']:<39} {r['count']:>6}x  {'would block  ' if r['blocked'] else ''}{r['title']}")
    return 0


def cmd_test(cfg, args) -> int:
    """Send a sample alert through the AI and Telegram."""
    from .analyst import Analyst
    from .notify import Dispatcher, Telegram
    engine = _engine(cfg)
    store, analyst, telegram = Store(":memory:"), Analyst(cfg, engine.store), Telegram(cfg)
    engine.store = analyst.store = store
    engine.firewall = NullFirewall()
    incident = engine.process(Event("web", "sqli", "TEST: SQL injection (UNION SELECT)", "medium", 100, "203.0.113.66",
                                    detail={"request": "GET /item?id=1 UNION SELECT user,pass FROM users", "status": 403}))
    print(f"AI analyst: {analyst.problem or f'asking {cfg.ai_name} ({cfg.ai_model}) now...'}")
    print(f"Telegram:   {'configured, sending now...' if telegram.enabled else 'not set up in /etc/guardian/secrets.env'}")
    try:
        Dispatcher(cfg, store, engine, analyst, telegram).handle(store.row("SELECT * FROM incidents WHERE id=?", incident))
    except ConnectionError as exc:
        print(f"Telegram failed: {exc}")
        return 1
    row = store.row("SELECT * FROM incidents WHERE id=?", incident)
    if row["analysis"]:
        print(f"AI answer:  {json.loads(row['analysis'])['summary']}")
    elif analyst.client:
        print(f"AI failed:  {analyst.problem}")
        return 1
    if telegram.enabled:
        print("Telegram message sent. Its buttons do nothing, because this was a test.")
    return 0


def cmd_doctor(cfg, args) -> int:
    from . import hostwatch
    from .containers import Docker
    bad = 0

    def report(ok: bool, text: str, fix: str = "") -> None:
        nonlocal bad
        bad += not ok
        print(f"[{'ok' if ok else '!!'}] {text}" + (f"\n     {fix}" if fix and not ok else ""))

    store = Store(cfg.db_path)
    report(time.time() - store.get("heartbeat", 0) < 60, "the service is running", "sudo systemctl status guardian")
    report(Firewall().ready(), "the firewall table is in place", "sudo systemctl restart guardian")
    report(cfg.auto_block, "automatic blocking is on", "set auto_block = true in guardian.toml")
    watched = [r["key"][5:] for r in store.rows("SELECT key FROM kv WHERE key LIKE 'tail:%'")]
    docker = Docker(cfg.docker)
    boxes = {c.log_path: f"container {c.name}" for c in docker.running()}
    watched = [boxes.get(path, path) for path in watched]
    report(bool(watched), f"watching {len(watched)} log files: {', '.join(watched) or 'none'}",
           "check the *_logs settings in guardian.toml")
    for c in docker.running():
        web = {80, 443} & set(c.public) or (c.host_network and "caddy" in c.image)
        if not web:
            continue
        report(bool(c.log_path), f"the log of web container {c.name} can{'' if c.log_path else 'not'} be read",
               f"Docker keeps it with the '{c.log_driver}' driver. Use json-file for this container.")
        if c.log_path:
            with open(c.log_path, "rb") as f:
                f.seek(max(0, os.path.getsize(c.log_path) - 1_000_000))
                recent = f.read()
            reader = parsers.AccessLog()  # the real reader, because start-up messages can look like visits
            for line in recent.decode("utf-8", "replace").splitlines():
                reader.parse_docker(line)
            visits = reader.take_totals().get("requests", 0)
            report(visits, f"container {c.name} {'writes' if visits else 'does not write'} down its visitors",
                   "Guardian saw no visits in its log. If it is Caddy, add the word log inside each site in the Caddyfile.")
        firewall = "coraza" in c.image or "modsecurity" in c.image or "guardian" in c.image
        report(firewall, f"{'a' if firewall else 'no'} web firewall protects container {c.name}",
               "Attacks inside forms are not stopped. See 'If your website runs in Docker' in /opt/guardian/README.md")
    exposed = store.get("exposed", [])
    report(not exposed, f"databases open to the internet, ports: {', '.join(map(str, exposed))}" if exposed
           else "no database is open to the internet", "sudo guardian close-port N")
    traps = store.get("trap_ports", [])
    print(f"[{'ok' if traps else '--'}] traps are open on ports: {', '.join(map(str, traps)) or 'none'}")
    states = hostwatch.sensor_states()
    for name, state in states.items():
        report(state == "active", f"{name} is {state}", "sudo systemctl status, or journalctl -u, will say why")
    report(bool(states), "at least one extra sensor is installed", "run install.sh again")
    for tool in ("clamscan", "trivy", "lynis"):
        print(f"[{'ok' if shutil.which(tool) else '--'}] {tool} is {'' if shutil.which(tool) else 'not '}installed")
    files = store.get("filewatch")
    report(bool(files), f"the ransomware guard is {'watching ' + (', '.join(files['folders']) or 'no folder yet') if files else 'not running'}",
           "journalctl -u guardian | grep files")
    report(bool(cfg.websites), f"your website's address is {'known: ' + ', '.join(cfg.websites) if cfg.websites else 'not set'}",
           'set websites = ["https://example.com"] in guardian.toml, so leaked files and changed pages are found')
    saved = backups.state(cfg)
    report(bool(saved) and not saved.get("problem"), "backups are " + (saved.get("problem") or f"working, newest is {saved['age_days']} days old" if saved else "not checked"),
           "set backup_files in guardian.toml to where your backups are stored")
    if cfg.remote_log:
        report(not store.get("remote_problem"), store.get("remote_problem") or "the second machine has a copy of every event", "check remote_log in guardian.toml")
    if cfg.site_token:
        report(not store.get("site_problem"), store.get("site_problem") or f"connected to {cfg.site_url}", "sudo guardian connect CODE, with a new code from the website")
    report(bool(cfg.networks()), "your own address is on the never-block list",
           "add it to never_block in guardian.toml so you cannot lock yourself out")
    telegram, key = bool(cfg.telegram_token and cfg.telegram_chat), bool(os.environ.get(cfg.ai_key_name)) or not cfg.ai_enabled
    report(telegram, f"Telegram is {'' if telegram else 'not '}set up", "sudo guardian setup")
    report(key, f"the key for {cfg.ai_name} is {'' if key else 'not '}set" if cfg.ai_enabled else "the AI is turned off in the settings", "sudo guardian setup")
    if shutil.which("nginx"):
        dump = subprocess.run(["nginx", "-T"], capture_output=True, text=True, errors="replace").stdout
        if "real_ip_header" in dump:
            report(False, "nginx is behind a proxy or CDN",
                   "The firewall sees the proxy's address, so it cannot block visitors that come through it. "
                   "The web firewall still stops their attacks. Add the proxy's ranges to never_block.")
    print("Everything looks good." if not bad else f"{bad} thing(s) to look at.")
    return int(bad > 0)


def cmd_remove_firewall(cfg, args) -> int:
    Firewall().remove()
    print("All Guardian blocks are removed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guardian", description="24/7 security agent for this server")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    def add(name: str, func, text: str):
        p = sub.add_parser(name, help=text)
        p.set_defaults(func=func)
        return p

    add("setup", cmd_setup, "connect Telegram and the AI")
    p = add("connect", cmd_connect, "show this server on the website, with a code from Add server")
    p.add_argument("code")
    p.add_argument("--site", required=True)
    p.add_argument("--allow-actions", action="store_true", help="let the website block, unblock and lock down")
    p.add_argument("--again", action="store_true", help="replace the connection this server has now")
    add("disconnect", cmd_disconnect, "end the connection with the website")
    add("status", cmd_status, "is everything running, and what happened today")
    add("incidents", cmd_incidents, "list recent incidents").add_argument("--limit", type=int, default=30)
    add("show", cmd_show, "everything about one incident").add_argument("id", type=int)
    add("blocked", cmd_blocked, "list blocked addresses")
    p = add("block", cmd_block, "block an address")
    p.add_argument("ip", type=_ip)
    p.add_argument("hours", type=float, nargs="?", default=24)
    add("unblock", cmd_unblock, "unblock an address").add_argument("ip", type=_ip)
    add("ask", cmd_ask, "ask the AI a question about this server").add_argument("question", nargs="+")
    from .hunts import HUNTS
    add("team", cmd_team, "what the AI team is doing and what it learned")
    add("case", cmd_case, "everything the AI team checked in one case").add_argument("id", type=int)
    add("hunt", cmd_hunt, "let the AI search for things that raised no alarm").add_argument("topic", nargs="?", choices=list(HUNTS))
    p = add("opinion", cmd_opinion, "tell the AI team whether a case was right")
    p.add_argument("id", type=int)
    p.add_argument("answer", choices=["right", "wrong"])
    p.add_argument("why", nargs="*")
    add("learn", cmd_learn, "use the pattern that the AI team found in a case").add_argument("id", type=int)
    add("forget", cmd_forget, "stop using a learned pattern").add_argument("id", type=int)
    add("dashboard", cmd_dashboard, "how to open the private web page")
    add("lockdown", cmd_lockdown, "let nobody connect for a while").add_argument("minutes", type=int, nargs="?")
    add("unlock", cmd_unlock, "end the lockdown")
    add("close-port", cmd_close_port, "close a port to the outside").add_argument("port", type=_port)
    add("open-port", cmd_open_port, "open it again").add_argument("port", type=_port)
    add("remove-decoys", cmd_remove_decoys, "delete the decoy files Guardian made")
    add("mute", cmd_mute, "stop reporting this kind of incident; it is still recorded").add_argument("id", type=int)
    add("unmute", cmd_mute, "report it again").add_argument("id", type=int)
    add("scan", cmd_scan, "run the malware, package and settings scans now")
    add("test", cmd_test, "send a sample alert through the AI and Telegram")
    add("doctor", cmd_doctor, "check that every part works")
    p = add("replay", cmd_replay, "check an old access log without blocking anything")
    p.add_argument("file")
    p.add_argument("-v", "--verbose", action="store_true")
    add("remove-firewall", cmd_remove_firewall, "delete Guardian's firewall table and every block in it")
    add("run", cmd_run, "run the service (systemd does this)")
    args = parser.parse_args(argv)
    if hasattr(os, "geteuid") and os.geteuid() != 0 and args.command != "replay":
        print("Run this with sudo.", file=sys.stderr)
        return 1
    logging.basicConfig(level=logging.INFO if args.command == "run" else logging.ERROR,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        return args.func(config.load(), args)
    except KeyboardInterrupt:
        return 130
    except (config.ConfigError, FirewallError, OSError) as exc:
        print(f"guardian: {exc}", file=sys.stderr)
        return 1
