# Developer guide

How the lab is built, file by file, and how to add a scenario or a detection.

## Flow

A small HTTP target writes one JSON event per request. Five scripts drive real attacks at it. The detector reads the captured events, groups them by source, applies thresholds inside a time window, and emits alerts mapped to MITRE ATT&CK.

## Files

### `lab/target.py`

The target. `/login` records a login attempt with its outcome, `/shell` records the command it was sent (it does not execute it), `/upload` records the size, and every other path is recorded as an HTTP request with its path and user agent. Each event is one JSON line with a timestamp and a source address, which is the shape an agent ships to a SIEM.

### `scenarios/`

Five bash scripts using curl: credential attempts across several users, requests for administrative and backup paths plus raw traversal requests, reverse shell commands, privilege escalation reconnaissance, and three large uploads.

### `logs/lab-target.jsonl`

The real capture produced by running those scripts against the target. Not hand written samples.

### `detector/rules.json`

Every rule declares an id, a name, a Wazuh style level, a MITRE technique, a window, a threshold, the event type it applies to, and either a field condition, a path pattern, a command pattern or a minimum size. `requires` links a rule to another one, which is how the successful login after failures rule works.

### `detector/detect.py`

The engine: load events, match a rule against each event, group by source IP, apply the window, honour the `requires` dependency, then emit an alert with the count, the first and last timestamp and the first few pieces of evidence. `summarize` counts by severity and by technique, and the writers produce JSON and Markdown.

### `wazuh/rules/local_rules.xml`

The same eight detections in native Wazuh syntax. Rules `100110` to `100114` are level 0 base rules that decode the event; `100100` to `100107` build on them with `if_matched_sid`, `frequency`, `timeframe` and `same_source_ip`.

### `docker-compose.yml`

Wazuh manager, indexer, dashboard and the target, with the rules and decoders mounted into the manager.

### `tests/`

Tests cover the detection logic, not the bash: threshold and window behaviour, the dependency between brute force and the successful login rule, the path and command patterns, the upload size threshold, the severity mapping and both report writers.

## Adding a scenario

1. Write a script in `scenarios/` that drives new traffic, and add a new event type in `lab/target.py` in the same JSON shape if you need one.
2. Run it against the target and look at the line it writes in `logs/lab-target.jsonl`.
3. Add the rule to `detector/rules.json` and the matching rule to `wazuh/rules/local_rules.xml`.
4. Add a test in `tests/test_detector.py` that builds the event and asserts the alert.
