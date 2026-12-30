# soc-lab

A small, runnable security operations lab: a vulnerable target, five attack scenarios that really execute, a detection rule set written for the events those attacks produce, and a detector that turns the captured logs into alerts mapped to MITRE ATT&CK.

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Wazuh](https://img.shields.io/badge/wazuh-4.9-3ba9ee)

## What is in here

| Path | What it is |
| --- | --- |
| `lab/target.py` | A small HTTP target with a login form, a command endpoint and an upload endpoint. Every request is written as a JSON event, which is what a real agent would ship to the SIEM. |
| `scenarios/01-bruteforce.sh` | 35 credential attempts across five usernames. Three of them succeed, which is what a real weak password list does. |
| `scenarios/02-web-scan.sh` | Requests for administrative, backup, debug and VCS paths with a scanner user agent, plus two raw directory traversal requests. |
| `scenarios/03-reverse-shell.sh` | Commands including `bash -i >& /dev/tcp/...` and `nc -e /bin/sh` submitted to the command endpoint. |
| `scenarios/04-privesc.sh` | Privilege escalation reconnaissance: `sudo -l`, setuid search, `crontab -l`, reads of `/etc/shadow` and `/root`. |
| `scenarios/05-exfiltration.sh` | Three 4 MB uploads, the shape of a staged archive leaving the network. |
| `logs/lab-target.jsonl` | The real capture produced by running those five scripts against the target in this repository. |
| `detector/rules.json` | Eight detection rules with levels, thresholds, time windows and MITRE technique IDs. |
| `detector/detect.py` | The rule engine: groups events by source, applies the window, honours rule dependencies and writes JSON and Markdown reports. |
| `wazuh/rules/local_rules.xml` | The same eight detections written as native Wazuh rules (base rules `100110`-`100114`, detections `100100`-`100107`). |
| `wazuh/decoders/local_decoder.xml` | JSON decoder for the target's event stream. |
| `docker-compose.yml` | Wazuh manager, indexer, dashboard and the lab target, with the custom rules mounted into the manager. |

## How the lab was validated

Docker is not available in the environment this repository was built in, so the full Wazuh stack was not started here. Everything that could be validated without it was:

1. The target was started locally and all five scenarios were executed against it. `logs/lab-target.jsonl` is that capture: 136 real events, not hand written samples.
2. The detector ran over the capture and produced `reports/alerts.json` and `reports/alerts.md`: **8 alerts, 1 critical, 3 high, 3 medium, 1 low**, one alert per rule.
3. The Wazuh rules in `wazuh/rules/local_rules.xml` are the same detections expressed in Wazuh syntax, ready to mount into the manager. Starting the stack is `docker compose up -d` and the rules load from the mounted volume.

To reproduce the capture:

```bash
python3 lab/target.py --port 8088 --log logs/lab-target.jsonl &
for scenario in scenarios/0*.sh; do bash "$scenario"; done
python3 detector/detect.py --events logs/lab-target.jsonl
```

## Detection results

```
[13] CRITICAL 100104 T1059 Reverse shell command submitted from 127.0.0.1 (2 events)
[12] HIGH     100101 T1078 Successful login after a burst of failures from 127.0.0.1 (2 events)
[12] HIGH     100106 T1003 Credential store read attempt from 127.0.0.1 (1 events)
[11] HIGH     100107 T1041 Large upload, possible data exfiltration from 127.0.0.1 (3 events)
[10] MEDIUM   100100 T1110 Repeated failed logins from one source from 127.0.0.1 (33 events)
[10] MEDIUM   100103 T1190 Directory traversal attempt from 127.0.0.1 (2 events)
[9]  MEDIUM   100105 T1548 Privilege escalation reconnaissance from 127.0.0.1 (4 events)
[8]  LOW      100102 T1595 Web content scanning from 127.0.0.1 (33 events)

events 136  alerts 8  critical 1  high 3  medium 3  low 1
```

## Rules

| Rule | Level | Detection | MITRE |
| --- | --- | --- | --- |
| 100100 | 10 | Five or more failed logins from one source in 60 seconds | T1110 Brute Force |
| 100101 | 12 | A successful login from a source that had just been failing | T1078 Valid Accounts |
| 100102 | 8 | Five or more requests for admin, backup or debug paths in 60 seconds | T1595 Active Scanning |
| 100103 | 10 | A request path containing `../` | T1190 Exploit Public-Facing Application |
| 100104 | 13 | A submitted command opening an interactive shell back to a host | T1059 Command and Scripting Interpreter |
| 100105 | 9 | Two or more enumeration commands in five minutes | T1548 Abuse Elevation Control |
| 100106 | 12 | A read attempt against a credential store | T1003 OS Credential Dumping |
| 100107 | 11 | An upload larger than one megabyte | T1041 Exfiltration Over C2 Channel |

Levels follow the Wazuh convention, so the same numbers drive both the Wazuh rule file and the standalone detector severity mapping (13+ critical, 11+ high, 9+ medium, below that low).

## Screenshots

Detector output over the real capture:

![Alerts](docs/screenshots/alerts.png)

The five attack scenarios executing:

![Scenarios](docs/screenshots/scenarios.png)

The captured event stream:

![Logs](docs/screenshots/logs.png)

Test suite:

![Tests](docs/screenshots/tests.png)

## Report structure

```json
{
  "tool": "soc-lab-detector",
  "events_analyzed": 136,
  "summary": {"total": 8, "by_severity": {"critical": 1, "high": 3, "medium": 3, "low": 1}},
  "alerts": [
    {"rule_id": "100104", "rule": "Reverse shell command submitted", "level": 13, "severity": "critical",
     "mitre": "T1059", "source_ip": "127.0.0.1", "count": 2, "evidence": []}
  ]
}
```

## Tests

```bash
python3 -m pytest tests -v
```

The suite covers the threshold and window logic, the dependency between the brute force and the successful login rule, the path and command patterns, the upload size threshold, the severity mapping and both report writers.

## Running the full stack

```bash
docker compose up -d
```

Then point a Wazuh agent at `/var/log/soc-lab/lab-target.jsonl` using `wazuh/ossec-agent.conf`, and the rules in `wazuh/rules/local_rules.xml` will fire on the same events this repository already detects offline.

## Legal warning

Everything here is for a lab you own. The target binds to loopback, the payloads are harmless commands recorded by a local listener, and no external host is contacted. Do not run the scenarios against a system you do not own or have written permission to test.

## License

MIT, see [LICENSE](LICENSE).

## Author

Mohamed Abu Al-Saud Izzat
Telegram: @A_Y_TR

## Copyright

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.
