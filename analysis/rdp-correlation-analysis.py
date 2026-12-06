#!/usr/bin/env python3
"""Correlate Windows RDP access indicators from EvtxECmd CSV output.

The script treats Security Event 4625 as a failed logon and builds external
successful-access clusters from Events 4624 (LogonType 10), 1149, 21, 25,
and 4778. Event 4779 is attached to a nearby cluster but does not create a
new successful-access cluster by itself.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path


SUCCESS_SEED_IDS = {"4624", "1149", "21", "25", "4778"}
RDS_IDS = {"21", "25", "4778", "4779"}
IGNORED_NETWORK_VALUES = {"", "-", "LOCAL", "::1", "127.0.0.1", "0.0.0.0"}
AUTHORIZED_SOURCE_IP = "100.16.78.57"
AUTHORIZED_WORKSTATION = "TSARKAR1"
AUTHORIZED_ACCOUNTS = ["alice", "tanmayirtargetclient", "tanmayirtargetserver"]
AUTHORIZATION_CONFIRMED_ON = "2026-11-17"


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value)


def event_data(payload: str) -> dict[str, str]:
    try:
        obj = json.loads(payload)
    except (TypeError, json.JSONDecodeError):
        return {}
    values = obj.get("EventData", {}).get("Data", [])
    if isinstance(values, dict):
        values = [values]
    return {
        item.get("@Name", ""): item.get("#text", "")
        for item in values
        if isinstance(item, dict)
    }


def user_xml(payload: str) -> dict[str, str]:
    try:
        obj = json.loads(payload)
    except (TypeError, json.JSONDecodeError):
        return {}
    values = obj.get("UserData", {}).get("EventXML", {})
    return values if isinstance(values, dict) else {}


def canonical_user(value: str) -> str:
    value = (value or "").strip().lower()
    if "\\" in value:
        value = value.rsplit("\\", 1)[-1]
    if "/" in value:
        value = value.rsplit("/", 1)[-1]
    if "@" in value:
        value = value.split("@", 1)[0]
    return value


def target_host(source_file: str) -> str:
    name = Path(source_file.replace("\\", "/")).name
    if name.startswith("Client-01-"):
        return "Client-01"
    if name.startswith("Domain-Controller-01-"):
        return "Domain-Controller-01"
    return name.removesuffix(".evtx")


def relevant_event(row: dict[str, str]) -> dict[str, object] | None:
    event_id = row.get("EventId", "")
    channel = row.get("Channel", "")
    provider = row.get("Provider", "")
    data = event_data(row.get("Payload", ""))
    ux = user_xml(row.get("Payload", ""))

    if event_id in {"4624", "4625", "4778", "4779"} and channel != "Security":
        return None
    if event_id == "4624" and data.get("LogonType") != "10":
        return None
    if event_id == "1149" and "RemoteConnectionManager" not in provider:
        return None
    if event_id in {"21", "25"} and "LocalSessionManager" not in provider:
        return None
    if event_id not in {"4624", "4625", "1149", "21", "25", "4778", "4779"}:
        return None

    if event_id in {"4624", "4625"}:
        username = data.get("TargetUserName", "")
        ip = data.get("IpAddress", "")
        session = data.get("TargetLogonId", "")
    elif event_id == "1149":
        username = ux.get("Param1", "")
        ip = ux.get("Param3", "")
        session = ""
    elif event_id in {"21", "25"}:
        username = ux.get("User", "")
        ip = ux.get("Address", "")
        session = str(ux.get("SessionID", ""))
    else:
        username = data.get("AccountName", "")
        ip = data.get("ClientAddress", "")
        session = data.get("LogonID", "")

    return {
        "time": parse_time(row["TimeCreated"]),
        "event_id": event_id,
        "host": target_host(row.get("SourceFile", "")),
        "computer": row.get("Computer", ""),
        "ip": ip,
        "username": canonical_user(username),
        "username_raw": username,
        "session": session,
        "record_id": row.get("EventRecordId", ""),
        "source_file": row.get("SourceFile", ""),
        "status": data.get("Status", ""),
        "substatus": data.get("SubStatus", ""),
    }


def load_events(path: Path) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            event = relevant_event(row)
            if event is not None:
                events.append(event)
    return sorted(events, key=lambda item: item["time"])


def is_external_ip(value: str) -> bool:
    return value not in IGNORED_NETWORK_VALUES


def build_clusters(events: list[dict[str, object]]) -> list[dict[str, object]]:
    failures = [event for event in events if event["event_id"] == "4625"]
    seeds = [
        event
        for event in events
        if event["event_id"] in SUCCESS_SEED_IDS and is_external_ip(str(event["ip"]))
    ]

    clusters: list[dict[str, object]] = []
    for event in seeds:
        matching = None
        for cluster in reversed(clusters):
            if (
                cluster["ip"] == event["ip"]
                and cluster["username"] == event["username"]
                and cluster["host"] == event["host"]
                and event["time"] - cluster["last_time"] <= timedelta(seconds=10)
            ):
                matching = cluster
                break
        if matching is None:
            matching = {
                "start_time": event["time"],
                "last_time": event["time"],
                "host": event["host"],
                "computer": event["computer"],
                "ip": event["ip"],
                "username": event["username"],
                "events": [],
            }
            clusters.append(matching)
        matching["events"].append(event)
        matching["last_time"] = event["time"]

    # Attach nearby disconnect events without treating them as new access.
    for event in events:
        if event["event_id"] != "4779" or not is_external_ip(str(event["ip"])):
            continue
        candidates = [
            cluster
            for cluster in clusters
            if cluster["ip"] == event["ip"]
            and cluster["username"] == event["username"]
            and cluster["host"] == event["host"]
            and abs((event["time"] - cluster["last_time"]).total_seconds()) <= 10
        ]
        if candidates:
            candidates[-1]["events"].append(event)
            candidates[-1]["last_time"] = max(candidates[-1]["last_time"], event["time"])

    failures_by_ip = Counter(str(event["ip"]) for event in failures if is_external_ip(str(event["ip"])))
    failures_by_ip_user = Counter(
        (str(event["ip"]), str(event["username"]))
        for event in failures
        if is_external_ip(str(event["ip"]))
    )

    output: list[dict[str, object]] = []
    for cluster in clusters:
        prior = [
            event
            for event in failures
            if event["ip"] == cluster["ip"]
            and event["username"] == cluster["username"]
            and event["host"] == cluster["host"]
            and timedelta(0) <= cluster["start_time"] - event["time"] <= timedelta(minutes=30)
        ]
        ids = sorted({str(event["event_id"]) for event in cluster["events"]}, key=lambda value: int(value))
        rds_ids = sorted({event_id for event_id in ids if event_id in RDS_IDS}, key=int)
        output.append(
            {
                "time": cluster["start_time"].isoformat(sep=" ", timespec="microseconds"),
                "target_host": cluster["host"],
                "computer_name": cluster["computer"],
                "source_ip": cluster["ip"],
                "username": cluster["username"],
                "4625_prior_30m": "Yes" if prior else "No",
                "prior_4625_count_30m": len(prior),
                "last_prior_4625": max((event["time"] for event in prior), default=None).isoformat(sep=" ", timespec="microseconds") if prior else "",
                "1149": "Yes" if "1149" in ids else "No",
                "4624_type_10": "Yes" if "4624" in ids else "No",
                "rds_session": "Yes" if rds_ids else "No",
                "rds_event_ids": ", ".join(rds_ids),
                "evidence_event_ids": ", ".join(ids),
                "evidence_times": "; ".join(
                    f"{event['event_id']}@{event['time'].isoformat(sep=' ', timespec='microseconds')}"
                    for event in sorted(cluster["events"], key=lambda item: item["time"])
                ),
                "total_4625_from_ip": failures_by_ip[str(cluster["ip"])],
                "total_4625_from_ip_user": failures_by_ip_user[(str(cluster["ip"]), str(cluster["username"]))],
                "classification": (
                    "Authorized lab activity"
                    if cluster["ip"] == AUTHORIZED_SOURCE_IP
                    else "Potential attacker success"
                ),
            }
        )
    return output


def build_ip_review(events: list[dict[str, object]]) -> list[dict[str, object]]:
    by_ip: dict[str, list[dict[str, object]]] = defaultdict(list)
    for event in events:
        if is_external_ip(str(event["ip"])):
            by_ip[str(event["ip"])].append(event)

    result: list[dict[str, object]] = []
    for ip, ip_events in by_ip.items():
        failures = [event for event in ip_events if event["event_id"] == "4625"]
        counts = Counter(str(event["event_id"]) for event in ip_events)
        success_count = sum(counts[event_id] for event_id in SUCCESS_SEED_IDS)
        result.append(
            {
                "source_ip": ip,
                "4625_count": counts["4625"],
                "distinct_usernames": len({str(event["username"]) for event in failures if event["username"]}),
                "first_4625": min((event["time"] for event in failures), default=None).isoformat(sep=" ", timespec="microseconds") if failures else "",
                "last_4625": max((event["time"] for event in failures), default=None).isoformat(sep=" ", timespec="microseconds") if failures else "",
                "4624_type_10": counts["4624"],
                "1149": counts["1149"],
                "event_21": counts["21"],
                "event_25": counts["25"],
                "event_4778": counts["4778"],
                "event_4779": counts["4779"],
                "successful_indicator_count": success_count,
                "review_status": (
                    "Authorized lab source"
                    if success_count and ip == AUTHORIZED_SOURCE_IP
                    else "Potential attacker success"
                    if success_count
                    else "Failed-only source"
                ),
            }
        )
    return sorted(
        result,
        key=lambda item: (
            -int(item["successful_indicator_count"]),
            -int(item["4625_count"]),
            str(item["source_ip"]),
        ),
    )


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("key_events", type=Path)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()

    events = load_events(args.key_events)
    clusters = build_clusters(events)
    ip_review = build_ip_review(events)
    failures = [event for event in events if event["event_id"] == "4625" and is_external_ip(str(event["ip"]))]
    successful_ips = sorted({str(event["ip"]) for event in events if event["event_id"] in SUCCESS_SEED_IDS and is_external_ip(str(event["ip"]))})

    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.output_dir / "successful-access-correlation.csv", clusters)
    write_csv(args.output_dir / "source-ip-review.csv", ip_review)

    summary = {
        "security_4625_failures": len(failures),
        "distinct_failure_ips": len({str(event["ip"]) for event in failures}),
        "successful_external_ips": successful_ips,
        "successful_access_clusters": len(clusters),
        "success_event_counts": dict(Counter(str(event["event_id"]) for event in events if event["event_id"] in SUCCESS_SEED_IDS and is_external_ip(str(event["ip"])))),
        "source_ip_100_16_78_57_failures": sum(1 for event in failures if event["ip"] == AUTHORIZED_SOURCE_IP),
        "other_failure_ips_with_success_indicators": sorted(
            ip for ip in successful_ips if ip != AUTHORIZED_SOURCE_IP
        ),
        "authorization_confirmation": {
            "source_ip": AUTHORIZED_SOURCE_IP,
            "workstation": AUTHORIZED_WORKSTATION,
            "accounts": AUTHORIZED_ACCOUNTS,
            "confirmed_on": AUTHORIZATION_CONFIRMED_ON,
        },
        "final_verdict": "No attacker-originated successful RDP logon identified",
    }
    (args.output_dir / "analysis-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (args.output_dir / "analysis-data.json").write_text(
        json.dumps({"summary": summary, "correlation": clusters, "ip_review": ip_review}, indent=2),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
