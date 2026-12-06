"""Extract a private review table from an EvtxECmd CSV (Python 3.11+)."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


ACTIONS = {
    "4720": "Created", "4726": "Deleted",
    "4728": "Added", "4729": "Removed",
    "4732": "Added", "4733": "Removed",
    "4756": "Added", "4757": "Removed",
}
REQUIRED = {"Channel", "EventId", "TimeCreated", "Computer", "EventRecordId", "Payload"}
FIELDS = (
    "Timestamp UTC", "Host", "Event ID", "Actor", "Target/member", "Group",
    "Action", "Classification", "Explanation", "Raw timestamp", "Recorded computer",
    "EventRecordId", "Source EVTX", "Actor domain", "Actor SID", "Actor logon ID",
    "Target or group domain", "Target or group SID", "Member SID",
)
STAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})"
    r"(?:[.,](\d+))?\s*([Zz]|[+-]\d{2}:?\d{2})?"
)


def clean(value):
    text = str(value).strip() if value is not None else ""
    return "" if text == "-" else text


def to_utc(raw, naive_zone):
    stamp = STAMP.fullmatch(raw)
    if not stamp:
        return "", "Check the timestamp format against the saved EVTX."
    day, clock, fraction, offset = stamp.groups()
    suffix = "+00:00" if offset and offset.lower() == "z" else offset or ""
    try:
        base = datetime.fromisoformat(f"{day}T{clock}{suffix}")
        if base.tzinfo is None:
            if naive_zone is None:
                return "", "CSV has no time offset; verify it against the saved EVTX."
            # Reject local times in a DST gap or ambiguous repeated hour.
            candidates = set()
            for fold in (0, 1):
                utc = base.replace(tzinfo=naive_zone, fold=fold).astimezone(timezone.utc)
                if utc.astimezone(naive_zone).replace(tzinfo=None) == base:
                    candidates.add(utc)
            if len(candidates) != 1:
                return "", "Ambiguous or nonexistent local time; use the saved EVTX."
            base = candidates.pop()
        utc_text = base.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        return utc_text + (f".{fraction}" if fraction else "") + "Z", ""
    except (ValueError, OverflowError):
        return "", "Check the timestamp value against the saved EVTX."


def event_data(raw):
    payload = json.loads(raw)
    for key in ("Event", "EventData"):
        if isinstance(payload, dict) and key in payload:
            payload = payload[key]
    if isinstance(payload, dict) and "Data" in payload:
        payload = payload["Data"]

    def value_of(value):
        if isinstance(value, dict):
            value = value.get("#text", value.get("Value", value.get("Text")))
        return clean(value) if not isinstance(value, (list, dict)) else ""

    if isinstance(payload, dict) and not ("@Name" in payload or "Name" in payload):
        result = {k: value_of(v) for k, v in payload.items()}
    else:
        result = {}
        for item in payload if isinstance(payload, list) else [payload]:
            if isinstance(item, dict):
                name = item.get("@Name", item.get("Name"))
                if isinstance(name, str):
                    result[name] = value_of(item)
    if not {"SubjectUserName", "TargetUserName", "MemberSid"} & result.keys():
        raise ValueError("account and group fields were not recognized")
    return result


def spreadsheet_cell(value):
    # Keep event-supplied values from being evaluated as formulas in Excel.
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else value


def build(input_path, review_dir, naive_zone):
    records = []
    seen = set()
    duplicates = 0
    payload_warnings = 0
    csv.field_size_limit(32 * 1024 * 1024)
    with input_path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        missing = REQUIRED - set(reader.fieldnames or ())
        if missing:
            raise ValueError("Missing EvtxECmd columns: " + ", ".join(sorted(missing)))
        for row in reader:
            event_id = clean(row["EventId"])
            if clean(row["Channel"]).casefold() != "security" or event_id not in ACTIONS:
                continue
            computer = clean(row["Computer"])
            record_id = clean(row["EventRecordId"])
            timestamp = clean(row["TimeCreated"])
            raw_payload = clean(row["Payload"])
            # Overlapping copies may contain the exact same logged event.
            key = (computer.casefold(), record_id, event_id, timestamp, raw_payload)
            if computer and record_id and timestamp:
                if key in seen:
                    duplicates += 1
                    continue
                seen.add(key)

            notes = []
            utc, problem = to_utc(timestamp, naive_zone)
            if problem:
                notes.append(problem)
            try:
                data = event_data(raw_payload)
            except ValueError:
                data = {}
                payload_warnings += 1
                notes.append("Payload could not be read; inspect the saved EVTX record.")

            membership = event_id not in ("4720", "4726")
            target = data.get("TargetUserName", "")
            member_sid = data.get("MemberSid", "") if membership else ""
            member = data.get("MemberName", "") if membership else ""
            actor = data.get("SubjectUserName", "")
            if not actor and data:
                notes.append("Actor name not recorded; check the actor SID.")
            if membership and not member and member_sid:
                notes.append("Member name not recorded; verify the SID before classifying.")
            if not target or (membership and not (member or member_sid)):
                notes.append("Target or member is missing; verify the saved record.")

            records.append({
                "Timestamp UTC": utc,
                "Host": computer,
                "Event ID": event_id,
                "Actor": actor,
                "Target/member": (member or member_sid) if membership else target,
                "Group": target if membership else "",
                "Action": ACTIONS[event_id],
                "Classification": "Unknown",
                "Explanation": " ".join(notes) or "Not yet reviewed.",
                "Raw timestamp": timestamp,
                "Recorded computer": computer,
                "EventRecordId": record_id,
                "Source EVTX": clean(row.get("SourceFile")),
                "Actor domain": data.get("SubjectDomainName", ""),
                "Actor SID": data.get("SubjectUserSid", ""),
                "Actor logon ID": data.get("SubjectLogonId", ""),
                "Target or group domain": data.get("TargetDomainName", ""),
                "Target or group SID": data.get("TargetSid", ""),
                "Member SID": member_sid,
            })

    if not records:
        raise ValueError("No matching Security events in this export. Check the source logs and coverage.")
    # Sort offset-resolved times first, then the unresolved rows by raw time.
    records.sort(key=lambda r: (
        not r["Timestamp UTC"],
        (r["Timestamp UTC"] or r["Raw timestamp"]).removesuffix("Z"),
        r["Recorded computer"].casefold(), r["EventRecordId"],
    ))
    review_dir.mkdir(parents=True, exist_ok=False)
    out = review_dir / "account-group-changes-review.csv"
    with out.open("x", newline="", encoding="utf-8-sig") as review:
        writer = csv.DictWriter(review, FIELDS)
        writer.writeheader()
        writer.writerows({k: spreadsheet_cell(v) for k, v in row.items()} for row in records)
    totals = Counter(r["Event ID"] for r in records)
    print(f"Rows written: {len(records)}; exact overlapping copies skipped: {duplicates}")
    print("Counts by Event ID: " + ", ".join(f"{key}={totals[key]}" for key in ACTIONS))
    for host, count in sorted(Counter(r["Recorded computer"] for r in records).items()):
        print(f"  {host or '(host not recorded)'}: {count}")
    print(f"Rows needing UTC verification: {sum(not r['Timestamp UTC'] for r in records)}")
    print(f"Rows with unrecognized or unreadable payloads: {payload_warnings}")
    print(f"Review CSV: {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evtxecmd_csv", type=Path)
    parser.add_argument("review_folder", type=Path, help="New directory for the private review copy")
    parser.add_argument(
        "--naive-zone",
        help="Verified timezone of offsetless CSV timestamps (UTC or an IANA zone)",
    )
    args = parser.parse_args()
    try:
        zone = None
        if args.naive_zone:
            zone = timezone.utc if args.naive_zone.upper() == "UTC" else ZoneInfo(args.naive_zone)
        build(args.evtxecmd_csv, args.review_folder, zone)
    except (OSError, ValueError, csv.Error, ZoneInfoNotFoundError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
