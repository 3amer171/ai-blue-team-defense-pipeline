# AI-Powered Blue Team Platform (CNC 411)

It reads security logs, finds attacks with rules and machine learning, explains why, and blocks them safely.

![Control room after an attack was contained](docs/screenshots/contained.jpg)

## Start

You need Docker Desktop and about 15 GB of free disk space. The first start downloads the local AI models (about 2.2 GB).

1. Copy `.env.example` to `.env`. Change the passwords if anyone else can reach your computer.
2. Run `docker compose up -d --build`
3. Open http://localhost:8080 and sign in as `analyst` or `admin`. The passwords are in your `.env` file.
4. Open **Exercise** and press **Start the demo**. The control room shows the attacks, and pop-ups ask for your decision.

With an NVIDIA card: `docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d --build`

| Task | Command |
|---|---|
| Stop | `docker compose down` |
| Start again with an empty database | `docker compose down`, then `docker volume rm blue-team_database blue-team_devices`, then start |
| Run the tests | `docker compose exec collector pytest -q -p no:cacheprovider tests` |
| Test the running website (needs Python) | `python tools/live_test.py` |

**Start the demo** clears the screen first: it undoes all blocks and archives old incidents. The audit log keeps everything.

## How it works

```
Logs -> Collector -> Database -> Detector -> Triage (local AI writes a summary)
                                     |
                                     v
                                   SOAR -> firewalls, hosts, accounts -> re-test -> GRC
                                     ^
                                  Analyst (dashboard: approve, reject, undo)
```

| Folder | What it does |
|---|---|
| `services/collector` | Turns FortiGate, Cisco, Windows and Linux logs into one format. Refuses unreadable logs, stores duplicates once |
| `services/detector` | Three ML models plus rules. Explains every alert with Shapley values, the original logs and what would have changed the answer |
| `services/triage` | RAG: finds matching MITRE ATT&CK notes, then a local AI (qwen2.5:3b) writes a summary. The next steps come from a fixed playbook. The AI cannot approve or block |
| `services/soar` | Decides what may run automatically, asks a human for the rest, blocks, re-tests, undoes, and reports to GRC |
| `services/devices` | **Simulated** FortiGate, Cisco, Linux, Windows, Active Directory and WAF |
| `services/replay` | Plays recorded attacks as if they were happening now, one by one or as a guided demo |
| `services/mock_grc` | Stand-in for the CNC 419 project |
| `services/dashboard` | The control room website |
| `docs/api` | API descriptions (OpenAPI 3.1) for the Red Team and GRC projects, with sample JSON in `examples` |
| `ML` | Datasets, training and evaluation |

### Safety rules

- Domain controllers, the gateway, the SIEM, the GRC server and break-glass accounts are never contained.
- Only blocking an address can happen automatically, and only with strong evidence, on a tier 3 or 4 asset, when at most 3 legitimate users would lose access (the "blast radius").
- Blocking one of our own machines always needs a person, because it takes that machine offline.
- The threat level (5 quiet, 1 act now) comes from fixed rules, not from the AI.
- Automatic blocks expire after 60 minutes. Every decision goes into an append-only audit log.
- The detector's database account cannot read the exercise tags, so it cannot cheat.
- The internal network has no internet access, and the AI runs locally.

## Data

| Data | Used for | Kind |
|---|---|---|
| [Loghub OpenSSH](https://github.com/logpai/loghub) | Login models, replay | Real server log |
| [RBA login dataset](https://github.com/das-group/rba-dataset) | Normal logins | Created by its authors from the behaviour of a real login service |
| [AIT Log Data Set V2.0](https://zenodo.org/records/5789064) (CC BY-NC-SA 4.0) | DNS model, Linux break-in | Test lab with simulated staff and real attack tools |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Windows evaluation, Cisco router takeover, ARP theft | Recorded lab attacks |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | Windows domain takeover, WMI, registry, Log4Shell | Recorded lab attacks |
| [Elastic integrations](https://github.com/elastic/integrations) | Checking that FortiGate and Cisco logs can be read | Sample device logs |
| [MITRE ATT&CK](https://attack.mitre.org) | RAG knowledge | Public reference |

## Results

Each model was tested on addresses, users or companies it never saw in training. Full numbers: `ML/results/metrics.json`.

| Test | Caught | Missed | False alarms | Normal correct |
|---|---|---|---|---|
| Login model | 3,602 | 253 | 5 | 7,480 |
| Anomaly model (never saw an attack) | 3,284 | 571 | 42 | 7,443 |
| DNS theft model | 3,301 | 9 | 0 | 26,676 |
| Whole engine, Windows and Linux together | 42 | 1 | 1 | 45 |

All nine attack recordings raise the expected ATT&CK techniques, and the normal recording raises no alert. The rules were written with these recordings available, so this shows coverage, not accuracy on unknown attacks.

No model was trained on an attack shown in the replays. The login models never saw the replayed SSH attackers. The DNS model learned from two companies (russellmitchell, wheeler), and the DNS replays use three others (santos, fox, shaw): on those it caught 1,349 of 1,349 with no false alarms.

To train again: `cd ML`, then `docker compose run --rm train-model` (also `train-anomaly`, `train-dns`). The prepared training tables are included. `evaluate` and rebuilding the tables also need the original OpenSSH and AIT logs in `ML/data/raw`, which are too large for GitHub.

## Known limits

- The devices are simulated. The re-test proves that the rule is active there, not that a live attacker was stopped on real hardware.
- The SSH attack labels come from our own rule: 50 or more failures and never a success. Attack and normal logins also come mostly from different datasets, so real-world results may be lower.
- The Windows part of the mixed test is very small: 5 attacker entries and 4 normal ones. Two of the attacker entries are the same machine, seen once by name and once by address.
- The stealth test has only 3 slow attackers. The login model caught 2.
- FortiGate and Cisco parsing is checked with public recorded and sample logs, not with our own devices.
- The replay keeps the original logs and their order, but changes their times and speed. "Company breach" joins two recordings from one company.
- The slow-guessing replay is sent quickly with its original times, so its detection time looks longer than it was.
- Cron persistence and unusual outbound connections were tested only with example logs we wrote. The outbound rule needs a log that contains the port, and plain auditd records do not give it in a readable form.
- This is a course project and is not ready for production.

## Connect the other projects

Set `MODE=integrated` and `GRC_URL` in `.env`, then add `-f docker-compose.integration.yml`. Send every request with the header `X-Service-Token` from `.env`.

- Red Team: send findings (JSON or SARIF 2.1.0) to `POST http://<this computer>:8001/api/v1/findings`, and logs to `/api/v1/ingest/{fortigate|cisco|windows|linux}` or syslog UDP 5514.
- GRC: we read `GET /api/v1/assets/profile` and send incidents to `POST /api/v1/incidents`.
