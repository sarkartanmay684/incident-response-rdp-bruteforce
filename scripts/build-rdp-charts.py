import argparse
import csv
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
plt.rcParams["text.parse_math"] = False

UTC = timezone.utc
ADMIN_IP = "100.16.78.57"
FOCUS_IP = "51.89.111.170"
EXPECTED = (35_712, 61, 684)


def event_data(payload):
    items = json.loads(payload)["EventData"]["Data"]
    if isinstance(items, dict):
        items = [items]
    return {
        item["@Name"]: str(item.get("#text") or "").strip()
        for item in items if isinstance(item, dict) and "@Name" in item
    }


def user_key(value):
    return value.strip().lower().rsplit("\\", 1)[-1].rsplit("/", 1)[-1].split("@", 1)[0]


def ip_key(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return None if addr.is_loopback or addr.is_unspecified else str(addr)


def export(path, columns, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        writer.writerows(rows)


def rank(counter):
    return sorted(counter.items(), key=lambda row: (-row[1], row[0]))


def run(source, out):
    by_hour, by_ip, by_user, by_codes = (Counter() for _ in range(4))
    ip_times = defaultdict(list)

    with source.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"EventId", "Channel", "TimeCreated", "Payload"}
        if missing := required - set(reader.fieldnames or []):
            raise SystemExit(f"Missing columns: {', '.join(sorted(missing))}")

        for row in reader:
            if row["EventId"].strip() != "4625" or row["Channel"].strip().lower() != "security":
                continue
            try:
                data = event_data(row["Payload"])
                t = datetime.fromisoformat(row["TimeCreated"].strip())
            except (ValueError, TypeError, KeyError) as error:
                raise SystemExit(f"Invalid payload or time at CSV line {reader.line_num}: {error}")

            # The project's EvtxECmd export uses UTC when no offset is shown.
            t = (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC)
            by_hour[t.replace(minute=0, second=0, microsecond=0)] += 1
            by_codes[tuple(data.get(k, "") for k in ("LogonType", "Status", "SubStatus"))] += 1
            name = user_key(data.get("TargetUserName", ""))
            ip = ip_key(data.get("IpAddress", ""))
            if name not in ("", "-"):
                by_user[name] += 1
            if ip:
                by_ip[ip] += 1
                ip_times[ip].append(t)

    observed = (sum(by_hour.values()), len(by_ip), len(by_user))
    print("Security 4625 rows, usable source IPs, normalized names:", observed)
    print("Failures without a usable source IP:", observed[0] - sum(by_ip.values()))
    print("Failures without an attempted name:", observed[0] - sum(by_user.values()))
    if observed != EXPECTED:
        raise SystemExit(f"STOP: expected {EXPECTED}; no output written.")

    ip_rows = rank(by_ip)
    user_rows = rank(by_user)
    top_ips = [(ip, n) for ip, n in ip_rows if ip != ADMIN_IP][:10]
    peak = max(sorted(by_hour), key=by_hour.get)
    print("Peak UTC:", peak.isoformat(), by_hour[peak])
    print("Top sources:", top_ips[:3])
    print("Top usernames:", user_rows[:4])
    print("Authorized administration source failures:", by_ip[ADMIN_IP])
    print("Top (LogonType, Status, SubStatus) combinations:", by_codes.most_common(5))

    cadence_rows, focus = [], []
    for ip, attempts in ip_rows:
        ts = sorted(ip_times[ip])
        gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
        within = [s for s in gaps if s <= 1800]
        n = len(within)
        in_band = sum(90 <= s <= 100 for s in within)
        rounded = Counter(int(s + 0.5) for s in within)
        freq = max(rounded.values(), default=0)
        mode = ";".join(str(s) for s in sorted(rounded) if rounded[s] == freq and freq > 1)
        cadence_rows.append((
            ip, attempts, len(gaps) - n + 1, n,
            round(median(within), 3) if n else "", mode,
            round(min(within), 3) if n else "", round(max(within), 3) if n else "",
            in_band, round(100 * in_band / n, 2) if n else ""
        ))
        if ip == FOCUS_IP:
            focus = within

    if not focus:
        raise SystemExit(f"STOP: no within-campaign intervals for {FOCUS_IP}; no output written.")
    focus_band = sum(90 <= s <= 100 for s in focus)
    print(f"{FOCUS_IP}: {by_ip[FOCUS_IP]:,} failures; "
          f"{focus_band:,}/{len(focus):,} within-campaign intervals in 90-100 s.")

    if out.exists():
        raise SystemExit(f"Output folder already exists: {out}. Choose a new folder.")
    chart_dir = out / "charts"
    chart_dir.mkdir(parents=True, exist_ok=False)

    step = timedelta(hours=1)
    first = min(by_hour)
    hours = [first + i * step for i in range((max(by_hour) - first) // step + 1)]

    export(out / "failures-per-hour.csv", ["HourUTC", "Failures"],
           ((t.strftime("%Y-%m-%dT%H:%M:%SZ"), by_hour[t]) for t in hours))
    export(out / "failures-by-ip.csv", ["SourceIP", "Failures", "Classification"],
           ((ip, n, "Authorized administration" if ip == ADMIN_IP else "Observed source")
            for ip, n in ip_rows))
    export(out / "failures-by-username.csv", ["TargetUsername", "Failures"],
           (("'" + u if u.lstrip().startswith(("=", "+", "-", "@")) else u, n)
            for u, n in user_rows))
    export(out / "cadence-by-source.csv",
           ["SourceIP", "Attempts", "Campaigns", "WithinCampaignIntervals", "MedianSeconds",
            "ModeRoundedSeconds", "MinSeconds", "MaxSeconds", "Intervals90To100", "Pct90To100"],
           cadence_rows)

    def save(fig, name):
        fig.savefig(chart_dir / name, dpi=180, bbox_inches="tight")
        plt.close(fig)

    def bars(rows, title, name):
        labels, counts = zip(*rows)
        fig, ax = plt.subplots(figsize=(9, 5), layout="constrained")
        marks = ax.barh(labels, counts, color="#285f85")
        ax.invert_yaxis()
        ax.set(title=title, xlabel="Security 4625 events", xlim=(0, max(counts) * 1.2))
        ax.bar_label(marks, labels=[f"{n:,}" for n in counts], padding=4)
        save(fig, name)

    fig, ax = plt.subplots(figsize=(11, 4), layout="constrained")
    ax.plot(hours, [by_hour[h] for h in hours], color="#285f85")
    ax.scatter([peak], [by_hour[peak]], color="#ad5027", zorder=3)
    locator = mdates.AutoDateLocator(tz=UTC)
    ax.xaxis.set_major_locator(locator)
    ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator, tz=UTC))
    ax.set(title="Security 4625 failures per hour", xlabel="Hour (UTC)",
           ylabel="Failed logon events")
    save(fig, "failures-per-hour.png")
    bars(top_ips, "Top source IPs (authorized admin excluded)", "top-source-ips.png")
    bars(user_rows[:10], "Top attempted usernames", "top-attempted-usernames.png")

    labels = ["<30", "30 to <60", "60 to <90", "90 to 100", ">100 to 180", ">180 to 1800"]
    counts = [0] * len(labels)
    for s in focus:
        i = 0 if s < 30 else 1 if s < 60 else 2 if s < 90 else 3 if s <= 100 else 4 if s <= 180 else 5
        counts[i] += 1
    fig, ax = plt.subplots(figsize=(10, 4), layout="constrained")
    ax.bar(labels, counts, color=["#285f85"] * 3 + ["#ad5027"] + ["#285f85"] * 2)
    ax.set(title=f"{FOCUS_IP}: {focus_band:,}/{len(focus):,} within-campaign gaps were 90-100 s",
           xlabel="Seconds between consecutive failed logon events", ylabel="Intervals")
    save(fig, f"cadence-{FOCUS_IP}.png")
    print(f"Done. Review the files under {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("key_events", type=Path)
    parser.add_argument("analysis_output", type=Path)
    args = parser.parse_args()
    run(args.key_events, args.analysis_output)