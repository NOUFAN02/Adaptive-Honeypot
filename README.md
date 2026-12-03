# Adaptive Cyber Deception

An SSH honeypot that **watches what an attacker is trying to do and changes the
trap to match**. It is built on Cowrie. Every command is classified against
MITRE ATT&CK, and each attacker is profiled (intent, how far the attack got,
threat score). The fake server then plants bait the attacker is
looking for. Every piece of bait is a unique *honeytoken*, so if it is used
again, even from another IP days later, it is traced back to the session that
stole it.

## How it works

```
 attacker ──ssh──► Cowrie (fake Debian server)
                     │  before each command runs:
                     ▼
              deception/engine.py ── classify ─► profile ─► policy ─► plant bait
                     │                                (only where the attacker
                     │                                 has not looked yet)
                     ▼  cowrie.json (incl. cowrie.deception.* events)
              backend/event_collector.py
                     │  sessions · MITRE analysis · deception actions ·
                     │  honeytokens (opened / used)
                     ▼
              database/deception.db ──► dashboard/app.py (http://127.0.0.1:5000)
```

| Part | File(s) | Job |
|---|---|---|
| Command parser | `backend/command_parser.py` | Splits `a; b && c \| d`, strips `sudo`/`nohup`/`busybox`, unpacks `bash -c "…"` and `$(…)` |
| Knowledge base | `backend/behaviour_knowledge.py` | 48 behaviours → 47 ATT&CK techniques (checked against the bundled dataset) |
| Classifier | `backend/classifier.py` | Best behaviour for each command part |
| Profiler | `backend/profiling.py` | Intent, kill-chain stage, threat score 0–100, engagement level |
| Deception engine | `deception/engine.py`, `bait.py`, `fsops.py` | Runs **inside Cowrie** and plants bait in that attacker's private filesystem |
| Collector | `backend/event_collector.py` | Follows the Cowrie log (resumes after restart, follows rotation) and stores everything |
| Dashboard | `dashboard/` | Overview, sessions + timeline + terminal replay, attacker map, ATT&CK coverage, honeytokens, deception log |
| Session replay | `backend/replay.py` | Plays back Cowrie's terminal recording of a session, with real timing |
| GeoIP | `backend/geoip.py` | Offline country + network (ASN) lookup of source IPs for the attacker map |
| Evaluation | `backend/evaluation.py`, `tests/` | Adaptive vs static comparison, classifier accuracy |

### Engagement levels

| Level | Who gets it | What happens |
|---|---|---|
| 0 Observe | no commands yet | nothing |
| 1 Basic | anyone who types | hide container give-aways (`/.dockerenv`, `/proc/1/cgroup`) |
| 2 Bait | threat score ≥ 15 | credential bait, tempting files in the directories they list, "just-in-time" files they ask for by name |
| 3 Deep | score ≥ 40, or any bait opened | fake database backup, internal hosts in `/etc/hosts`, `known_hosts`, breadcrumbs to "other servers" |

### The traps

| Attacker does… | Engine plants… |
|---|---|
| `ls ~`, `ls /root` | `notes.txt` (admin password, backup server), `.bash_history` with breadcrumbs |
| hunts credentials (`cat /etc/shadow`, `find -name id_rsa`, …) | `~/.aws/credentials`, `/var/www/html/.env`, `~/.ssh/id_rsa_backup` + `~/.ssh/config` |
| asks for a file by name (`cat ~/.aws/credentials`) | that file, just before the command runs |
| network discovery (`ip a`, `cat /etc/hosts`) | internal servers in `/etc/hosts` (random per session) |
| privilege-escalation search (`sudo -l`, `find -perm -4000`) | world-writable root cron script `/opt/scripts/db_backup.sh` |
| `ls /var/backups` | `db_backup_<date>.sql` with user table and API token |
| clears logs or history | allowed to "work"; everything is still recorded outside the honeypot |

**Consistency rule:** the engine records every directory listing and file read
for each attacker. It never adds a file to a directory that attacker has already
listed, and never changes a file they have already read.

## Quick start (fresh clone)

**Needs:** a Linux VM (Kali, Debian 12+ or Ubuntu 22.04+; WSL2 works for local
testing), Python 3.11+, `git`, `curl`. Use a VM, not your everyday machine: it is a
honeypot.

```bash
sudo apt install -y git curl python3 python3-venv     # if not already there
git clone <repository-url> AdaptiveCyberDeception
cd AdaptiveCyberDeception
bash setup.sh        # once, as your normal user (NOT root): installs Cowrie, downloads ATT&CK
./run.sh             # starts honeypot + collector + dashboard; choose [2] for port 2222
```

`setup.sh` creates `Honeypot/cowrie-env` with Cowrie 3.1.7 (the version the deception
hook is tested against), Cowrie's runtime folders, and `mitre/enterprise-attack.json`
(ATT&CK v20.1). None of these are in git.

### Try it

1. Open the dashboard: http://127.0.0.1:5000
2. In another terminal, "attack" the honeypot (password `password123`):

   ```bash
   ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 -p 2222
   ```
3. Behave like an intruder and watch the engine react (Sessions tab, Deception log):

   ```bash
   uname -a; whoami; id          # reconnaissance (one command per line from here)
   cat /etc/passwd
   ip a                          # threat score now passes 15 -> Bait level
   ls ~                          # bait appears: notes.txt
   cat ~/notes.txt               # opens bait -> Deep level
   cat /etc/shadow               # credential hunting -> ~/.aws/credentials, .env, SSH key planted
   cat ~/.aws/credentials        # a unique honeytoken
   sudo -l                       # privilege-escalation bait: /opt/scripts/db_backup.sh
   ls /var/backups               # fake DB backup
   exit
   ```

   Order matters: bait is only planted in a folder the attacker has not listed yet,
   so `ls ~` as the very first command shows no `notes.txt` (consistency rule).
4. Log in again and type one of the stolen values (e.g. the AWS key) in a command:
   the dashboard flags the **honeytoken as used** and links both sessions.
5. In Sessions, select the session and press **▶ Replay** to watch the terminal recording.

No live honeypot? See [Demo without a live honeypot](#demo-without-a-live-honeypot).

## Running it

`run.sh` does everything: on the first run it loads MITRE ATT&CK, connects the
engine to Cowrie and downloads the GeoIP data, then it starts Cowrie, the collector
and the dashboard. It first asks where to accept connections:

```
    Where should the honeypot accept connections?
      [1] Real SSH port 22  - looks like a normal server to scanners/attackers (needs sudo)
      [2] Port 2222 only    - safe default, connect with  ssh -p 2222
```

* **[1] Real port 22** — adds an iptables redirect `22 -> 2222`, so anything probing
  the normal SSH port reaches the honeypot. Cowrie still listens on 2222; the
  redirect is removed again by `./run.sh stop`. Needs `sudo`. If a real SSH server
  is on port 22, inbound port-22 logins go to the **honeypot**, so administer the VM
  from its console or move your real sshd first.
* **[2] Port 2222** — the safe default; nothing else on the machine is touched.

Other commands:

```bash
./run.sh real       # start on port 22 without the prompt
./run.sh default    # start on port 2222 without the prompt
./run.sh status     # what is running, and whether port 22 is redirected
./run.sh stop       # stop everything and remove the port-22 redirect
```

From another VM, attack it with `ssh root@<vm-ip> -p 2222` (or just `ssh root@<vm-ip>`
in real mode). Live collector output: `tail -f logs/collector.log`. The dashboard
listens on 127.0.0.1 only; from another machine use an SSH tunnel:
`ssh -L 5000:127.0.0.1:5000 <user>@<vm-ip>`, then open http://127.0.0.1:5000.

First-run setup is safe to repeat; `run.sh` skips any step already done.
`python3 scripts/install_cowrie_hook.py --uninstall` restores Cowrie's original
`honeypot.py`. Nothing besides Python's standard library is needed outside Cowrie.

## Session replay and attacker map

**Replay.** In the Sessions tab, select a session and press **▶ Replay terminal**.
It plays back what the attacker's screen showed, including their typing and
corrections, from Cowrie's own recording (`Honeypot/var/lib/cowrie/tty/`, named in
the `cowrie.log.closed` event). Speed 1–8×, a seek bar, and "skip idle time".
Cowrie writes the recording when the session ends, so a session still in progress
shows its commands only. Sessions imported before this feature need one rebuild:

```bash
python3 -m backend.event_collector --rebuild --once
```

**Attackers tab.** A world map of where sessions come from (circle area = sessions),
plus the top countries and networks (ASN: the hosting provider or ISP). Lookups are
**offline**: attacker IPs are never sent to any service. `run.sh` downloads the free
DB-IP lite data (about 30 MB, CC BY 4.0) on the first run; refresh it monthly with

```bash
python3 -m backend.geoip --update      # then restart: ./run.sh stop && ./run.sh
python3 -m backend.geoip 8.8.8.8       # test a lookup
```

If the VM has no internet access, download `dbip-country-lite-YYYY-MM.csv.gz` and
`dbip-asn-lite-YYYY-MM.csv.gz` from db-ip.com elsewhere, copy them over and run
`python3 -m backend.geoip --import <country file> <asn file>`. Private and lab
addresses (192.168.x, 10.x, 127.0.0.1 ...) are listed as "LAN" and kept off the map.
The world map is bundled (`dashboard/static/world.json`, Natural Earth, public
domain); `scripts/build_world_map.py` rebuilds it.

## Settings — `deception/settings.json`

```json
{ "mode": "adaptive", "max_level": 3, "ab_adaptive_ratio": 0.5 }
```

* `adaptive` uses the deception engine for every session.
* `static` is plain Cowrie, the baseline for comparison.
* `ab` makes each session randomly adaptive or static. **Use this when collecting data for
  the evaluation**, so both groups face the same attackers in the same period.

The file is re-read at every new session, so no restart is needed.

## Tests and evaluation

```bash
python3 -m tests.test_classifier   # classifier accuracy on 96 labelled real-world commands (109 parts)
python3 -m tests.test_engine       # engine against Cowrie's real filesystem (no Cowrie needed)
python3 -m backend.evaluation      # adaptive vs static comparison + honeytoken + accuracy summary
python3 -m backend.mitre_mapper    # every ATT&CK ID in the knowledge base exists in the dataset
python3 -m backend.event_collector --rebuild --once   # rebuild the database from all Cowrie logs
```

## Demo without a live honeypot

`scripts/generate_demo_log.py` plays scripted attackers through the real engine
and writes a **synthetic** Cowrie log. The scenarios are a credential thief, the
same operator returning from another IP with the stolen secrets, a Mirai-style
malware dropper, a brute-forcer, a crypto-miner, a backdoor installer, and static baseline
sessions. It uses documentation-only IP ranges and its own database:

```bash
python3 -m scripts.generate_demo_log
export ACD_COWRIE_LOG=demo/cowrie-demo.json ACD_DB=database/demo.db
python3 -m backend.mitre_loader
python3 -m backend.event_collector --rebuild --once
python3 -m dashboard.app
```

The demo shows that the system works. It is **not evidence** that adaptive
deception keeps real attackers engaged longer, because those scripts were
written to follow bait. For that claim, collect real sessions in `ab` mode and
report `backend.evaluation`.

## Safety

* Run the honeypot on an isolated VM. Block outbound traffic from it except what
  Cowrie needs, so a compromised honeypot cannot attack others.
* All bait is fake: invented hosts (`*.corp.local`), private `10.20.x.x`
  addresses, random keys. Nothing points at a real system.
* The dashboard listens on 127.0.0.1 only and shows attacker-typed text safely:
  no HTML is ever built from it, and a Content-Security-Policy blocks injected
  scripts. Do not expose it publicly.
* `Honeypot/var/lib/cowrie/ssh_host_*_key` are private keys. Never commit them.
