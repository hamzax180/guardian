# Guardian

A security agent that lives on your Linux server and works 24 hours a day. It watches everything that
reaches the server, blocks attackers by itself, and tells you on Telegram in plain language.

## Install

You need Ubuntu 22.04 or newer, or Debian 12 or newer. With everything on, plan for 4 GB of memory and 10 GB of
free disk. The installer leaves out the parts that do not fit; `--light` does that on purpose. Debian 12 no longer offers
Suricata, so there you get everything except the watch on network traffic.

If your website runs in Docker, read [the Docker section](#if-your-website-runs-in-docker) after installing.

Replace `USER` with the name you log in with (often `root`, `ubuntu` or `debian`) and `SERVER` with the server's address.

**Before you start,** take a snapshot of the server if your host offers one, and make sure you can open its web console.
That is your way back in if you ever lock yourself out.

**1. Copy this folder to the server.** In PowerShell, from inside this folder:

```powershell
scp -r . USER@SERVER:guardian
```

If your server uses another SSH port, add `-P 2222` here and `-p 2222` to every `ssh` command.
If you log in as `root` and the server says `sudo: command not found`, leave out the word `sudo` everywhere.

**2. Install it.** Log in with `ssh USER@SERVER`, keep that window open until the end, and run:

```bash
cd ~/guardian && sudo bash install.sh
```

It shows what it will install and asks before it starts. Check that your own address is behind "Never blocked".
If your website is busy and you want to be careful, add `--waf-detect-only`: the web firewall in nginx or Apache then only
reports. When its reports are all real attacks, run the installer again without it.

If the connection drops halfway, log in and run the same command again. It carries on.

**3. Connect Telegram and the AI:**

```bash
sudo guardian setup
```

**4. Tell Guardian about your website and backups.** Open the settings with `sudo nano /etc/guardian/guardian.toml`,
find these two lines, remove the `#` in front and put in your own values. Save with Ctrl+O, Enter, Ctrl+X, then run
`sudo systemctl restart guardian`:

```toml
websites = ["https://example.com"]
backup_files = ["/srv/backups/*.sql.gz"]
```

Then check everything with `sudo guardian doctor`.

**5. Check that you can still get in.** Open a second window and log in again before you close the first one.

**To update later,** repeat steps 1 and 2. Your settings, keys and history are kept.

## If your website runs in Docker

Guardian finds the containers that face the internet by itself and reads their logs, so scanners and attacks in web
addresses are blocked right away. Attacks inside forms do not appear in logs. To stop those too, put the web firewall
in front.

**Caddy.** `/opt/guardian/caddy-waf` builds the normal Caddy image with the firewall inside.

1. Copy that folder next to your compose file, and run `sudo install -d -m 750 /var/log/guardian-waf/caddy`.
2. In your compose file, change the Caddy service:

   ```yaml
   caddy:
     build: ./caddy-waf          # instead of image: caddy:2-alpine
     image: guardian-caddy
     volumes:
       - /var/log/guardian-waf/caddy:/var/log/guardian-waf    # add this line, keep the others
   ```

3. At the top of your Caddyfile, and inside every site:

   ```
   {
       order coraza_waf first
   }
   import /etc/guardian/waf.caddy

   example.com {
       import guardian_waf
       reverse_proxy app:3000
   }
   ```

4. Run `docker compose up -d --build caddy`, then `sudo guardian doctor`.

**Anything else.** See `/opt/guardian/docker-waf/docker-compose.yml`, a separate firewall container.

**Published databases.** Docker opens published ports past `ufw`. Guardian warns you when a database can be reached
from outside and offers to close the port.

## What protects what

| Threat | Caught by | What happens |
|---|---|---|
| SQL injection, XSS, command injection, file access | ModSecurity with the OWASP Core Rule Set | The request is stopped, and the address is blocked if it keeps going |
| The same attacks in URLs, plus scanners such as sqlmap | Guardian's own rules, from the access log | The address is blocked at once |
| Password guessing on SSH and website logins | Guardian and CrowdSec | The address is blocked |
| A login right after many failed ones | Guardian | Critical alert |
| Known bad addresses | CrowdSec's shared list | Blocked before they try anything |
| Exploits and malware traffic on the network | Suricata | Blocked, or alerted if your server is the one sending |
| Strange programs, shells and file access | Falco | Alert |
| Port scanners and bots | Traps: fake services on unused ports | One touch and the address is blocked |
| Remote-control shells, also inside containers | Guardian, every 3 seconds | The shell is ended and its address blocked |
| Crypto miners, programs in temporary folders, servers that start a shell | Guardian | Alert with Stop and Pause container buttons |
| Someone looking around for passwords | A decoy password file | Alert |
| Databases open to the internet | Guardian | Alert with a Close port button |
| Stolen data and unusual traffic | Guardian learns each hour's normal traffic | Alert when it is far above normal, after 3 days of learning |
| Ransomware, also inside containers | Guardian sees every file that is written and by which program | The program is frozen after about 10 files. You choose Stop or Continue |
| Many files deleted at once | Guardian | Alert with a Stop button |
| Backups that stopped, shrank or cannot be read | Guardian, daily | Alert |
| Slow password guessing, and guessing spread over many addresses | Guardian counts a whole day, per address and per account | All of them are blocked. Addresses you logged in from before are spared |
| Wrong passwords on mail and FTP servers (Postfix, Dovecot, Exim, vsftpd, ProFTPD, Pure-FTPd) | Guardian | The address is blocked |
| Password guessing on PostgreSQL, MySQL, MariaDB and MongoDB | Guardian | The address is blocked |
| A database being copied to a stranger | Guardian counts the data each address receives | The address is blocked within seconds of passing 50 MB |
| Stolen accounts on your own app | Guardian, if your app [writes down its logins](#logins-of-your-own-app) | Alert. Addresses that try many accounts are blocked |
| Web shells, defaced pages, card-stealing scripts | Guardian, the moment the file is written, and on the live page every hour | Critical alert with a Quarantine button |
| Passwords and keys that visitors can download | Guardian asks your website for them every hour | Critical alert, also when someone really downloaded one |
| Malicious npm and pip packages, also inside containers | Guardian and the public OSV list | Critical alert |
| Rootkits: hidden programs, modules and ports, replaced system files | Guardian, hourly and daily | Critical alert |
| Visitors who hold connections open to exhaust the website | Guardian | The address is blocked |
| Far more email leaving than normal | Guardian | Alert |
| Malware | ClamAV, daily | Critical alert with a Quarantine button |
| Changed passwords, SSH keys, sudo or cron files, new open ports | Guardian | Alert |
| Out-of-date packages, container images and weak settings | Trivy and Lynis, daily | Alert when something new appears |
| Someone switching off a sensor | Guardian | Alert |

Blocks last 1 hour the first time, then 6 hours, 1 day and 7 days.

When several signs of an intruder appear within two hours, Guardian joins them into one **break-in** alert with a
timeline and the addresses that attacked just before, and offers to lock the server down.

**Lockdown** stops every new connection from outside for an hour, except from your `never_block` addresses. Your website
is offline while it lasts. It ends by itself, even if Guardian is not running.

## Logins of your own app

Guardian cannot see who logs in to an app you wrote, unless the app writes it down. Make the folder once:

```bash
sudo install -d -o YOUR_APP_USER -m 750 /var/log/guardian-app
```

Then add one line to your login code. Node:

```js
import { appendFile } from "node:fs";
const noteLogin = (user, ip, ok, role = "") =>
  appendFile("/var/log/guardian-app/logins.json", JSON.stringify({ user, ip, ok, role }) + "\n", () => {});
```

Python:

```python
import json
def note_login(user, ip, ok, role=""):
    with open("/var/log/guardian-app/logins.json", "a") as f:
        f.write(json.dumps({"user": user, "ip": ip, "ok": ok, "role": role}) + "\n")
```

`ip` has to be the visitor's address, not your proxy's. Never write the password. If the app runs in a container, mount
the folder into it. Guardian keeps only a shortened name such as `al***@ex***`.

You are then told when someone gets into an account after wrong passwords from a new place, when an administrator logs in
from a new place, and when one address tries many accounts.

## A copy on a second machine

An intruder with root rights can switch Guardian off and delete its history. Two settings help against that:

- `remote_log` sends every event to another machine straight away. That machine needs a log server that accepts syslog.
  With rsyslog, put this in `/etc/rsyslog.d/guardian.conf` there and restart it:

  ```
  module(load="imtcp")
  input(type="imtcp" port="6514" ruleset="guardian")
  ruleset(name="guardian") { action(type="omfile" file="/var/log/guardian-copy.log") }
  ```

  Then set `remote_log = "tcp://THAT_MACHINE:6514"`. This is not encrypted, so use it only over a private network or VPN.
  Over the internet, use a log service that offers `tls://`.
- `heartbeat_url` is visited every 5 minutes. A service such as healthchecks.io warns you when the visits stop.

## The dashboard

```bash
sudo guardian dashboard
```

This prints how to open a private page. It can only be reached through SSH, so it adds no way in from the internet.
Treat its link like a password.

- **The Commander:** a 3D robot that leads the AI defenders. Ask it anything, or press "Report to me". While it thinks you
  see what it looks up, then it answers. When the team decides something while the page is open, it tells you by itself.
  Blue light is normal. Orange means that someone may have got in; it stays for a day, or until you press "Yes" or "No"
  under "Was the team right?". "Turn on voice" lets it speak. The AI writes the words, and your own computer makes the
  voice, so the sound costs nothing and is sent nowhere. The small drones around it are the members of the team; they light up while they work.
  The robot is drawn live by your own graphics card, not by the server. It needs about 4 seconds and 120 MB of graphics
  memory at first, and it adapts its sharpness to your computer. Without a graphics card you get the text only.
- **AI defenders:** the team at work, live: who looks at what, what the critic doubts, and what was decided.
- **The wall:** your server is in the middle, and each piece of the wall around it is one of its guards. A guard that stops
  working turns red. Every dot is an address that attacked: outside the wall if it is blocked, inside if it can still
  connect. Select a dot to see what it did. The page updates every 10 seconds.
- **Incidents:** filter by severity or search. "Got in?" is the AI's opinion, not a proven fact.
- **Buttons:** block or unblock an address, close a database port that is open to the internet, or lock down the server.

## The AI analyst

An AI reads each incident of medium severity or higher and explains what happened, whether the attacker got
in, and what to do. Attackers write part of what it reads, so it advises and does not control. The only things
it can do by itself are raise an incident's severity and lengthen a block that already exists.

**Choose who does this:** `sudo guardian setup` asks for Claude or DeepSeek, and for the key.

| | Claude | DeepSeek |
|---|---|---|
| Get a key at | platform.claude.com | platform.deepseek.com |
| `ai_model` in the settings | `claude-opus-5-6` | `deepseek-v4-pro`, or the cheaper `deepseek-flash` |
| Your data | The default model keeps it for 30 days | Its privacy policy says data is stored in China and may be used to train its models |
| Answer format | Guaranteed by the service | Checked by Guardian, which asks once more if it is wrong |

Only the one you choose is ever contacted. If it does not answer, the alert is sent without an explanation.

- Detection and blocking are done by fixed rules and keep working without the AI.
- For high and critical incidents it first looks around: earlier events, everything an address did on the website,
  running programs, open connections, and file dates and owners. These look-ups only read. They cannot change anything
  or show what is in a file.
- You can ask the Commander things: on the dashboard, with `/ask did anyone log in last night?` in Telegram, or `sudo guardian ask "..."`.
- It is limited to 10 incidents or questions an hour and 50 a day, so an attack cannot run up your bill. With
  Claude, expect a few US cents each, and more for the 10 a day that may include look-ups. DeepSeek charges less per word.
- Log excerpts, and program and connection lists during look-ups, are sent to the AI you chose. Passwords, tokens and email
  addresses that Guardian recognises are removed first. Set `ai_enabled = false` to
  send nothing.

## The AI team

One AI can miss something or believe an attacker's lie. For high and critical incidents a team works on the case:

1. Up to four **detectives** look at the same time: the website, the server itself, the network, and the attacker's past.
2. The **critic** tries to prove them wrong. A detective has to check again and answer a serious objection.
3. The **Commander** weighs it all and decides: was it an attack, did they get in, and what should you do now.

A **hunter** also searches once a day for what raised no alarm, such as attackers who stay below the limits.
Start it yourself with "Search now" on the dashboard or `sudo guardian hunt`.

What keeps the team honest and harmless:

- A claim only counts if the look-up behind it was really made. Guardian checks that, not the AI.
- A strong sign of a break-in cannot be talked away by the Commander.
- If an attacker writes text that gives your AI orders, that is itself reported as part of the attack.
- It recommends, and you press the button. It can lengthen a block by itself, nothing more. With `ai_may_block = true` it
  may also block an address for one day, but only one that was caught attacking and that never logged in.
- It can suggest a new attack pattern. Guardian first tests it on your own logs, and it is used only if you say so.
- It starts at most 6 cases in 24 hours (`ai_team_cases_per_day`), and all AI work stops at 1.5 million tokens a day
  (`ai_tokens_per_day`). A case took about 70,000 tokens in tests with a stand-in AI; a real one may take more. Look at
  "Used today" on the dashboard and at your bill in the first days, and lower the limits if you like. `ai_team = false`
  turns the team off, and `ai_hunt_hours = 0` turns off the daily search.

## All your servers on one website

The folder `website/` holds a website where the owner of several servers sees them together. See
[its own guide](website/README.md). Add server on that website gives you a line with a code that works once:

```bash
sudo guardian connect CODE --site https://guardian.example.com
```

- This server calls the website, over an encrypted connection. The website cannot call this server, so you open no port.
- It sends: how many attacks and visits there were, incidents of medium severity or higher with the attacker's address and
  the AI's explanation, which guards work, and which addresses are blocked. It never sends passwords, keys, files or log files.
- The website can only look. With `--allow-actions` it may also ask for four things: block, unblock, lock down, and end a
  lockdown. This server checks each one by its own rules, so an address on your never-block list stays safe. Set
  `site_actions = false` to take that back.
- If the website is down or your plan ends, nothing changes here. `sudo guardian disconnect` ends the connection.

## Commands

```
sudo guardian status            is it running, and what happened today
sudo guardian incidents         recent incidents
sudo guardian show 12           everything about incident 12
sudo guardian blocked           who is blocked now
sudo guardian unblock 1.2.3.4   remove a block
sudo guardian block 1.2.3.4 48  block for 48 hours
sudo guardian mute 12           stop reporting that kind of incident (unmute 12 to undo)
sudo guardian dashboard         how to open the private web page
sudo guardian ask "..."         ask the Commander about this server
sudo guardian team              what the AI team works on, and its latest cases
sudo guardian case 3            how the team worked out case 3
sudo guardian hunt              let the hunter search now
sudo guardian opinion 3 wrong "my own backup"   tell the team it was wrong (or: right)
sudo guardian learn 3           use the attack pattern found in case 3 (forget N to undo)
sudo guardian lockdown          let nobody connect for an hour (unlock to end it)
sudo guardian close-port 6379   close a port to the outside (open-port 6379 to undo)
sudo guardian scan              run the daily scans now
sudo guardian replay FILE       check an old access log without blocking anyone
sudo guardian doctor            check that every part works
sudo guardian test              send yourself a sample alert
sudo guardian connect CODE --site https://...   show this server on the website (disconnect to end it)
```

In Telegram: `/status`, `/blocked`, `/block IP`, `/unblock IP`, `/lockdown`, `/unlock`, `/closeport N`, `/openport N`,
`/ask`. Anyone in the connected chat can use them, so
use a private chat.

## If something goes wrong

**You are locked out.** Blocks end by themselves, the first one after an hour. To get in sooner, use your
host's web console and run `sudo guardian unblock YOUR_IP`, then add your address to `never_block` in
`/etc/guardian/guardian.toml`.

**The web firewall blocks something legitimate on your site.** Run `sudo guardian incidents` and
`sudo guardian show N` to see the rule number, then add it to
`/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`, for example:

```
SecRule REQUEST_URI "@beginsWith /admin/editor" "id:1000,phase:1,pass,nolog,ctl:ruleRemoveById=942100"
```

To make it only report while you test, change `SecRuleEngine On` to `DetectionOnly` in
`/etc/guardian/waf/base.conf` (nginx) or `/etc/modsecurity/guardian.conf` (Apache), then restart the web server.

**Guardian stops one of your own programs or reports something normal.** Press "Ignore from now on" on the alert. To stop
it from ending or freezing programs at all, set `auto_kill = false` and `auto_freeze = false` in
`/etc/guardian/guardian.toml`.

**A backup or encryption program was frozen.** Press "Let it continue" on the alert, or run `sudo kill -CONT NUMBER` with the
number from the alert. It goes on where it stopped.

**Remove Guardian:** `sudo bash /opt/guardian/uninstall.sh`

## What it cannot do

- **Stop every attack.** It makes breaking in much harder. You still need updates, strong passwords or SSH
  keys, and backups kept somewhere else.
- **Absorb a large DDoS.** That has to be stopped before it reaches the server, for example by Cloudflare.
- **Block visitors who come through a proxy or CDN at the firewall.** The server sees the proxy's address, so
  add the proxy's ranges to `never_block`. The web firewall still stops their attacks.
- **Check every byte of a very large upload.** An attack hidden in a form beside a large file is found up to these sizes:

  | Web server | Checked up to | Bigger uploads |
  |---|---|---|
  | Caddy with the firewall | 64 MB | Let through, only the first 64 MB is checked |
  | Apache | 64 MB | Refused. Change `SecRequestBodyLimit` in `/etc/modsecurity/guardian.conf` |
  | nginx | 13 MB | Let through, the form fields are not checked. nginx itself refuses more than 1 MB unless you set `client_max_body_size` |
  | Separate firewall container | 13 MB | Refused. Change `MODSEC_REQ_BODY_LIMIT` in its compose file |

- **Fix unsafe code.** If your site has an SQL injection hole, this hides it from attackers. Fix the code too.
- **Survive an attacker who already has root.** They can switch off anything on the machine. A
  [copy on a second machine](#a-copy-on-a-second-machine) at least keeps the evidence.
- **Save every file from ransomware.** The first 10 or so are lost before it is sure. Only a backup in another place brings
  them back, and Guardian does not make backups.
- **Notice a small theft with the right password.** A copy of a database under about 50 MB looks like normal use. Close the
  database port to the internet instead: `sudo guardian close-port 5432`.
- **See wrong passwords on Redis.** Redis does not write them down. Many quick connections from a new address are still noticed.
- **Be sure about rootkits.** One deep enough in the kernel can lie to every check. A clean result is a good sign, not proof.

## Files

| Where | What |
|---|---|
| `/etc/guardian/guardian.toml` | Settings |
| `/etc/guardian/secrets.env` | Telegram and AI keys, readable by root only |
| `/var/lib/guardian/` | History and quarantined files |
| `journalctl -u guardian` | The agent's own log |

Tests: `python3 -m unittest discover tests` (on Linux).
