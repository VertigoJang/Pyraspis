"""`pyraspis score`: which rules pointed at attackers and which at this host's own traffic."""
import csv, datetime, json, os

from pyraspis import score
from pyraspis.alerts import Ignore
from pyraspis.flowlog import META

DAY = datetime.date(2026, 12, 19)
T0 = datetime.datetime(2026, 12, 19).timestamp()
ME, ATK, CDN, STRANGER = "192.0.2.1", "198.51.100.7", "203.0.113.5", "203.0.113.99"


def eve(at, src, sid, msg, sport=40000, dport=22):
    t = datetime.datetime.fromtimestamp(T0 + at).astimezone().isoformat()
    return json.dumps({"timestamp": t, "event_type": "alert", "src_ip": src, "src_port": sport,
                       "dest_ip": ME, "dest_port": dport, "alert": {"gid": 1, "signature_id": sid, "signature": msg}})


def judges(tmp_path, **over):
    flows = tmp_path / "flows-20261219-000000.csv"
    with open(flows, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=META, restval=0)
        w.writeheader()
        w.writerow({"ts_ms": int((T0 + 50) * 1000), "src_ip": ME, "src_port": 50000, "dst_ip": CDN,
                    "dst_port": 443, "protocol": 6, "net": "home", "dir": "out", "part": "start"})
    os.utime(flows, (T0 + 80000, T0 + 80000))
    j = {"recs": [(T0 + 100, T0 + 200, ATK)], "user": {}, "skip": set(),
         "out": score.outbound(str(tmp_path), [DAY]), "practice": []}
    j.update(over)
    return j


def rows(tmp_path, lines, **over):
    p = tmp_path / "eve.json"
    p.write_text("\n".join(lines + ['{"event_type":"flow","src_ip":"203.0.113.99"}']) + "\n")
    found = list(score.alerts_since(str(p), datetime.datetime(2026, 12, 19)))
    return {r["rule"]: r for r in score.table(found, Ignore(), **judges(tmp_path, **over))}


def test_rotated_files_are_read_compressed_or_not_and_old_ones_are_left_closed(tmp_path):
    import gzip
    p = tmp_path / "eve.json"
    p.write_text(eve(900, ATK, 2001219, "ET SCAN Potential SSH Scan") + "\n")
    (tmp_path / "eve.json.1").write_text(eve(800, CDN, 2001219, "ET SCAN Potential SSH Scan") + "\n")
    for name, at in (("eve.json.2.gz", 700), ("eve.json-20261218.gz", 600)):
        with gzip.open(tmp_path / name, "wt") as f:
            f.write(eve(at, STRANGER, 2100498, "GPL ATTACK_RESPONSE id check") + "\n")
    (tmp_path / "eve.json.3.gz").write_bytes(b"\x1f\x8b not really gzip")
    os.utime(tmp_path / "eve.json-20261218.gz", (T0 - 5, T0 - 5))          # last written before the window
    found = list(score.alerts_since(str(p), datetime.datetime(2026, 12, 19)))
    assert sorted(a["src"] for a, _ in found) == sorted([ATK, CDN, STRANGER])


def test_each_judge_speaks_for_what_it_knows(tmp_path):
    r = rows(tmp_path, [
        eve(150, ATK, 2001219, "ET SCAN Potential SSH Scan"),                 # the recording's attacker, in its time
        eve(900, ATK, 2001219, "ET SCAN Potential SSH Scan"),                 # same source and day: counted once
        eve(300, CDN, 2100498, "GPL ATTACK_RESPONSE id check", sport=443, dport=50000),   # a server this host called
        eve(310, ME, 2100498, "GPL ATTACK_RESPONSE id check"),                # this host's own packets
        eve(320, STRANGER, 2100498, "GPL ATTACK_RESPONSE id check")])         # nobody knows
    assert (r["1:2001219"]["attack"], r["1:2001219"]["false"], r["1:2001219"]["score"], r["1:2001219"]["alerts"]) == (1, 0, 1, 2)
    assert (r["1:2100498"]["attack"], r["1:2100498"]["false"], r["1:2100498"]["none"], r["1:2100498"]["score"]) == (0, 2, 1, -2)
    assert r["1:2100498"]["by"] == {"direction": 2}


def test_the_attacker_outside_its_recording_is_not_an_attack(tmp_path):
    r = rows(tmp_path, [eve(5000, ATK, 2001219, "ET SCAN Potential SSH Scan")])
    assert (r["1:2001219"]["attack"], r["1:2001219"]["none"]) == (0, 1)


def test_the_user_and_a_practice(tmp_path):
    r = rows(tmp_path, [eve(300, STRANGER, 2001219, "ET SCAN Potential SSH Scan"),
                        eve(310, CDN, 2001219, "ET SCAN Potential SSH Scan"),
                        eve(7000, "203.0.113.50", 2001219, "ET SCAN Potential SSH Scan")],
             user={STRANGER: "block", CDN: "unblock"}, practice=[(T0 + 6000, T0 + 8000)])
    x = r["1:2001219"]
    assert (x["attack"], x["false"], x["practice"], x["score"]) == (1, 1, 1, 0)


def test_proposals_change_nothing_and_need_three_sources(tmp_path):
    three = [eve(300 + n, f"203.0.113.{n}", 2100498, "GPL ATTACK_RESPONSE id check") for n in (11, 12, 13)]
    skip = {f"203.0.113.{n}" for n in (11, 12, 13)}
    r = rows(tmp_path, three, skip=skip)
    p = score.proposals(list(r.values()))
    assert len(p) == 1 and '"1:2100498" to ids.review_rules' in p[0]
    assert score.proposals(list(rows(tmp_path, three[:2], skip=skip).values())) == []
    info = rows(tmp_path, [eve(150, ATK, 2034636, "ET INFO Python SimpleHTTP ServerBanner")])
    assert info["1:2034636"]["now"] == "review" and "cannot block now" in score.proposals(list(info.values()))[0]
