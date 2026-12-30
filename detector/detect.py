import argparse
import json
import os
import re
import sys
from datetime import datetime

LEVEL_TO_SEVERITY = [(13, "critical"), (11, "high"), (9, "medium"), (0, "low")]


def load_rules(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)["rules"]


def load_events(path):
    events = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    return events


def parse_ts(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError):
        return None


def severity_for(level):
    for minimum, name in LEVEL_TO_SEVERITY:
        if level >= minimum:
            return name
    return "low"


def matches_condition(event, condition):
    for key, expected in condition.items():
        if event.get(key) != expected:
            return False
    return True


def matches_rule(rule, event):
    if rule.get("event") and event.get("event") != rule["event"]:
        return False
    condition = rule.get("condition")
    if condition and not matches_condition(event, condition):
        return False
    path_pattern = rule.get("path_pattern")
    if path_pattern and not re.search(path_pattern, event.get("path", "")):
        return False
    command_pattern = rule.get("command_pattern")
    if command_pattern and not re.search(command_pattern, event.get("command", ""), re.I):
        return False
    min_bytes = rule.get("min_bytes")
    if min_bytes and int(event.get("bytes", 0)) < int(min_bytes):
        return False
    return True


def within_window(rule, group):
    window = int(rule.get("window_seconds", 0))
    if window <= 0:
        return group
    stamps = [parse_ts(item.get("ts")) for item in group]
    stamps = [stamp for stamp in stamps if stamp is not None]
    if not stamps:
        return group
    latest = max(stamps)
    return [item for item, stamp in zip(group, stamps) if (latest - stamp).total_seconds() <= window]


def run_detection(events, rules):
    alerts = []
    triggered = {}
    ordered = sorted(rules, key=lambda rule: 0 if not rule.get("requires") else 1)
    for rule in ordered:
        candidates = [event for event in events if matches_rule(rule, event)]
        grouped = {}
        for event in candidates:
            grouped.setdefault(event.get("source_ip", "unknown"), []).append(event)
        for source, group in grouped.items():
            group = sorted(group, key=lambda item: item.get("ts", ""))
            windowed = within_window(rule, group)
            if len(windowed) < int(rule.get("threshold", 1)):
                continue
            requires = rule.get("requires")
            if requires and not any(alert["rule_id"] == requires and alert["source_ip"] == source for alert in alerts):
                continue
            alert = {
                "rule_id": rule["id"],
                "rule": rule["name"],
                "level": rule["level"],
                "severity": severity_for(rule["level"]),
                "mitre": rule["mitre"],
                "source_ip": source,
                "count": len(windowed),
                "first_seen": windowed[0].get("ts", ""),
                "last_seen": windowed[-1].get("ts", ""),
                "description": rule["description"],
                "evidence": [summarize_event(item) for item in windowed[:5]],
            }
            alerts.append(alert)
            triggered[rule["id"]] = triggered.get(rule["id"], 0) + 1
    alerts.sort(key=lambda alert: (-alert["level"], alert["rule_id"]))
    return alerts


def summarize_event(event):
    parts = [event.get("ts", ""), event.get("event", "")]
    if event.get("path"):
        parts.append(event["path"])
    if event.get("user"):
        parts.append("user={}".format(event["user"]))
    if event.get("command"):
        parts.append("cmd={}".format(event["command"][:80]))
    if event.get("bytes"):
        parts.append("bytes={}".format(event["bytes"]))
    if event.get("success") is not None:
        parts.append("success={}".format(event["success"]))
    return " ".join(parts)


def summarize(alerts):
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_mitre = {}
    for alert in alerts:
        by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1
        by_mitre[alert["mitre"]] = by_mitre.get(alert["mitre"], 0) + 1
    return {"total": len(alerts), "by_severity": by_severity, "by_mitre": dict(sorted(by_mitre.items()))}


def write_json(report, path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def write_markdown(report, path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    summary = report["summary"]
    lines = [
        "# SOC lab detection report",
        "",
        "Events analysed: {}  |  Alerts: {}".format(report["events_analyzed"], summary["total"]),
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for severity in ("critical", "high", "medium", "low"):
        lines.append("| {} | {} |".format(severity.upper(), summary["by_severity"][severity]))
    lines.extend(["", "| MITRE technique | Alerts |", "| --- | --- |"])
    for technique, count in summary["by_mitre"].items():
        lines.append("| {} | {} |".format(technique, count))
    lines.extend(["", "## Alerts", "", "| Rule | Level | Severity | MITRE | Source | Count | Window |", "| --- | --- | --- | --- | --- | --- | --- |"])
    for alert in report["alerts"]:
        lines.append("| {} {} | {} | {} | {} | {} | {} | {} -> {} |".format(
            alert["rule_id"], alert["rule"], alert["level"], alert["severity"], alert["mitre"],
            alert["source_ip"], alert["count"], alert["first_seen"], alert["last_seen"]))
    lines.extend(["", "## Evidence", ""])
    for alert in report["alerts"]:
        lines.append("### {} {}".format(alert["rule_id"], alert["rule"]))
        lines.append("")
        lines.append(alert["description"])
        lines.append("")
        for item in alert["evidence"]:
            lines.append("- `{}`".format(item))
        lines.append("")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines).rstrip() + "\n")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Apply the lab detection rules to captured events.",
        epilog='Mohamed Abu Al-Saud Izzat - Telegram @A_Y_TR - © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.',
    )
    parser.add_argument("--events", default="logs/lab-target.jsonl")
    parser.add_argument("--rules", default="detector/rules.json")
    parser.add_argument("--json-out", default="reports/alerts.json")
    parser.add_argument("--md-out", default="reports/alerts.md")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    try:
        events = load_events(args.events)
        rules = load_rules(args.rules)
    except OSError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    alerts = run_detection(events, rules)
    report = {
        "tool": "soc-lab-detector",
        "events_file": args.events,
        "rules_file": args.rules,
        "events_analyzed": len(events),
        "summary": summarize(alerts),
        "alerts": alerts,
    }
    write_json(report, args.json_out)
    write_markdown(report, args.md_out)
    if not args.quiet:
        for alert in alerts:
            print("[{}] {:<7} {:<6} {} {} from {} ({} events)".format(
                alert["level"], alert["severity"].upper(), alert["rule_id"], alert["mitre"],
                alert["rule"], alert["source_ip"], alert["count"]))
        summary = report["summary"]
        print("")
        print("events {}  alerts {}  critical {}  high {}  medium {}  low {}".format(
            report["events_analyzed"], summary["total"], summary["by_severity"]["critical"],
            summary["by_severity"]["high"], summary["by_severity"]["medium"], summary["by_severity"]["low"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
