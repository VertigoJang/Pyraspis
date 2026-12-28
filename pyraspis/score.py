"""A score table for the rules and detectors (`pyraspis score`).

Judges that do not guess say whether the source of an alert was an attacker; the
first that speaks decides:
  recording  the attacker of an attack recording made here, during that recording: +1
  user       blocked by hand: +1; unblocked by hand or kept in `skip:`: -1
  direction  the flow log shows this host started the connection (the source is this
             host itself, or the server and port it called that day): -1
A source no judge knows is "none"; alerts inside a practice that no recording names
are "practice". Neither scores. One rule, one source and one day count once.

  python3 -m pyraspis.score [--days 14] [--sources] [--json]

Reads alert files, flow log, recording notes, manual-block log (root). Changes
nothing: the last lines are proposals for the user.
"""
import argparse, collections, csv, datetime, glob, gzip, json, os, sys

from pyraspis import config, quality, status
from pyraspis.alerts import (ENCRYPTED_PORTS, IGNORE_RANGES, PAYLOAD_PREFIXES, REVIEW_PREFIXES,
                            REVIEW_RULES, Ignore, alert_time, parse_alert, rotated)
from pyraspis.collect import DATA
from pyraspis.policy import norm_ip

MIN_FALSE = 3        # sources judged false before a proposal


def alerts_since(path, since):
    """(alert, local time) of the alerts in `path` and its rotated files (compressed
    ones too), none older than `since`. A file last written before `since` is not opened."""
    for p in [path] + rotated(path) + sorted(glob.glob(glob.escape(path) + "*.gz"), reverse=True):
        try:
            if os.path.getmtime(p) < since.timestamp():
                continue
            f = gzip.open(p, "rb") if p.endswith(".gz") else open(p, "rb")
        except OSError:
            continue
        with f:
            try:
                for raw in f:
                    if b'"event_type"' in raw and b'"alert"' not in raw:
                        continue                  # eve.json: flow, dns, stats lines
                    al = parse_alert(raw.decode("utf-8", "replace"))
                    t = alert_time(al.get("ts")) if al else None
                    if al and al.get("src") and t and t >= since:
                        yield al, t
            except (OSError, EOFError):           # a compressed file that is cut short
                continue


def recordings(path=None):
    """[(start, end, attacker)] of the recordings whose note names an attacker."""
    out = []
    for f in glob.glob(os.path.join(path or os.path.join(DATA, "attack"), "*.json")):
        try:
            with open(f, encoding="utf-8") as fh:
                n = json.load(fh)
            a = float(n["start_epoch"])
            if n.get("attacker"):
                out.append((a, a + float(n.get("seconds") or 0), norm_ip(str(n["attacker"]))))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out


def manual(path=None):
    """{ip: "block" | "unblock"}: the last thing the user did to an address by hand."""
    out = {}
    try:
        with open(path or status.MANUAL, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                    out[norm_ip(str(e["ip"]))] = e["action"]
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        pass
    return out


def outbound(flow_dir, days):
    """{day: (own addresses, {(server, port)})} from the rows this host started."""
    out = {d: (set(), set()) for d in days}
    for d in days:
        for path in quality.files_for(flow_dir, d):
            try:
                with open(path, newline="", encoding="utf-8", errors="replace") as f:
                    for r in csv.DictReader(f):
                        if r.get("dir") != "out":
                            continue
                        try:
                            day = datetime.date.fromtimestamp(int(r["ts_ms"]) / 1000)
                            port = int(r["dst_port"])
                        except (KeyError, TypeError, ValueError, OverflowError, OSError):
                            continue
                        if day in out:
                            out[day][0].add(norm_ip(r["src_ip"]))
                            out[day][1].add((norm_ip(r["dst_ip"]), port))
            except OSError:
                continue
    return out


def judge(al, t, recs, user, skip, out, practice):
    """("attack" | "false" | "practice" | "none", which judge)."""
    src, ts = al["src"], t.timestamp()
    if any(a <= ts <= b and src == who for a, b, who in recs):
        return "attack", "recording"
    if quality.inside(ts, practice):
        return "practice", "practice"
    if user.get(src) == "block":
        return "attack", "user"
    if user.get(src) == "unblock" or src in skip:
        return "false", "user"
    own, called = out.get(t.date(), ((), ()))
    if src in own or (src, al.get("sport")) in called:
        return "false", "direction"
    return "none", ""


def table(alerts, ignore, **judges):
    """One row per rule: sources judged attack / false / none / practice."""
    rows = {}
    for al, t in alerts:
        key = (al["ids"], al.get("gid", 1), al.get("sid"))
        r = rows.setdefault(key, {"detector": al["ids"], "rule": f"{al.get('gid', 1)}:{al.get('sid')}",
                                  "msg": al.get("msg", ""), "alerts": 0, "cases": {},
                                  "now": "ignored" if ignore(al) else "review" if ignore.review_only(al) else "block"})
        r["alerts"] += 1
        r["cases"].setdefault((al["src"], t.date()), judge(al, t, **judges))
    out = []
    for r in rows.values():
        n = collections.Counter(v for v, _ in r["cases"].values())
        r.update(attack=n["attack"], false=n["false"], none=n["none"], practice=n["practice"],
                 score=n["attack"] - n["false"],
                 by=dict(collections.Counter(w for _, w in r["cases"].values() if w)))
        out.append(r)
    return sorted(out, key=lambda r: (r["score"], -r["false"], r["rule"]))


def proposals(rows, min_false=MIN_FALSE):
    out = []
    for r in rows:
        if r["now"] == "block" and r["attack"] == 0 and r["false"] >= min_false and r["detector"] != "ml":
            out.append(f"{r['rule']} ({r['msg']}): {r['false']} sources judged false, none judged an attack. "
                       f"It can block now. To make it review-only, add \"{r['rule']}\" to ids.review_rules.")
        elif r["now"] != "block" and r["attack"] > 0 and r["false"] == 0:
            out.append(f"{r['rule']} ({r['msg']}): {r['attack']} sources judged attacks, none judged false, "
                       f"and it cannot block now ({r['now']}).")
        elif r["detector"] == "ml" and r["false"] >= min_false and r["false"] > r["attack"]:
            out.append(f"ML detector: {r['false']} sources judged false against {r['attack']} attacks: "
                       "look at ml.threshold and at the training data before it blocks.")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default=None)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--sources", action="store_true", help="list the addresses behind each count")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    c = config.load(a.config)
    i = c["ids"]
    files = [p for p in dict.fromkeys([i.get("alert_file"), (c.get("ml") or {}).get("alert_file")]) if p]
    if not os.access(c["capture"]["dir"], os.R_OK | os.X_OK) or not any(os.access(p, os.R_OK) for p in files):
        sys.exit("cannot read the flow log or the alert files (run as root: sudo pyraspis score)")
    today = datetime.date.today()
    days = [today - datetime.timedelta(days=n) for n in range(max(1, a.days))]
    since = datetime.datetime.combine(days[-1], datetime.time())
    ignore = Ignore(i.get("ignore_gids") or [], i.get("ignore_rules") or [],
                    i.get("encrypted_ports", ENCRYPTED_PORTS), i.get("payload_rule_prefixes", PAYLOAD_PREFIXES),
                    i.get("payload_block", False), i.get("review_rules", REVIEW_RULES),
                    i.get("ignore_ranges", IGNORE_RANGES), i.get("review_prefixes", REVIEW_PREFIXES))
    found = [x for p in files for x in alerts_since(p, since)]
    rows = table(found, ignore, recs=recordings(), user=manual(),
                 skip={norm_ip(str(x)) for x in c.get("skip") or ()},
                 out=outbound(c["capture"]["dir"], days), practice=quality.practice_windows())
    props = proposals(rows)
    first = min((t for _, t in found), default=None)
    if a.json:
        for r in rows:
            r["cases"] = len(r["cases"])
        print(json.dumps({"since": str(since), "first_alert": str(first), "rules": rows, "proposals": props},
                         ensure_ascii=False, indent=1))
        return 0
    print(f"alerts since {since:%Y-%m-%d}: {len(found)}" + (f", the oldest at {first:%m-%d %H:%M}" if first else ""))
    print(f"  {'score':>5} {'atk':>4} {'false':>5} {'none':>5} {'prac':>5} {'alerts':>7}  {'now':<7} {'rule':<13} what")
    for r in rows:
        print(f"  {r['score']:>+5d} {r['attack']:>4} {r['false']:>5} {r['none']:>5} {r['practice']:>5} {r['alerts']:>7}  "
              f"{r['now']:<7} {r['rule']:<13} {r['detector']}: {r['msg'][:60]}")
        if a.sources:
            for (s, d), (v, w) in sorted(r["cases"].items(), key=str):
                print(f"          {d} {s}  {v}" + (f" ({w})" if w else ""))
    print("  counts are sources per day; score = atk - false; now = what the rule may do today")
    print("proposals (nothing is changed):" if props else "proposals: none")
    for p in props:
        print("  - " + p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
