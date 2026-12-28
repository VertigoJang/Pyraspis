"""Practice mode and `pyraspis start/stop` on a host without pyraspis-ids.

pyraspis-ids is Snort's unit. A host whose alerts come from Suricata has none
(the Debian test machine never had it; on the test laptop it was removed on
2026-12-10). `practice start` named it in one `systemctl stop` with the others
and threw the answer away: Pyraspis kept running, `practice end` then wanted the
missing unit to be active, and reported a failure every time."""
import json
import subprocess
import time

import pytest

import pyraspis.collect
from pyraspis import config, ctl, practice, practicerec, xdp


@pytest.fixture
def host(monkeypatch, tmp_path):
    flows = tmp_path / "flows"
    flows.mkdir()
    conf = tmp_path / "pyraspis.yaml"
    conf.write_text("backend: nft\ncapture:\n  dir: %s\nids:\n  alert_file: /var/log/suricata/eve.json\n" % flows)
    h = {"calls": [], "known": {"pyraspis-xdp", "pyraspisd", "pyraspis-capture"},
         "up": {"pyraspis-xdp": "active", "pyraspisd": "active", "pyraspis-capture": "active"},
         "off_at_boot": set(), "reason": None, "complaint": "", "state": tmp_path / "practice.json"}

    def systemctl(action, *units):
        h["calls"].append((action,) + units)
        if not h["complaint"]:
            for u in units:
                if action == "stop":
                    h["up"][u] = "inactive"
                if action in ("start", "restart"):
                    h["up"][u] = "active"
                if action == "disable":
                    h["off_at_boot"].add(u)
                if action == "enable":
                    h["off_at_boot"].discard(u)
        return h["complaint"]

    monkeypatch.setattr(config, "DEFAULT_PATH", str(conf))
    monkeypatch.setattr(practice, "STATE", str(h["state"]))
    monkeypatch.setattr(practice, "LOG", str(tmp_path / "practice.log"))
    monkeypatch.setattr(practice, "_systemctl", systemctl)
    monkeypatch.setattr(practice, "_active", lambda u: h["up"].get(u, "inactive"))
    monkeypatch.setattr(practice, "_enabled", lambda u: "not-found" if u not in h["known"]
                        else "disabled" if u in h["off_at_boot"] else "enabled")

    def collect(argv):
        h["calls"].append(("collect",) + tuple(argv))
        h["reason"] = "practice: lab" if argv[0] == "pause" else None

    monkeypatch.setattr(practice, "collect", collect)
    monkeypatch.setattr(practice, "pause_reason", lambda: h["reason"])
    monkeypatch.setattr(practice.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(xdp, "PIN_DIR", str(tmp_path / "no-pins"))
    monkeypatch.setattr(pyraspis.collect, "paused", lambda: False)
    monkeypatch.setattr(practicerec, "running", lambda: False)
    return h


def test_practice_start_stops_what_is_installed_and_says_what_is_not(host, capsys):
    assert practice.start("lab") == 0
    stop = [c for c in host["calls"] if c[0] == "stop"]
    assert stop == [("stop", "pyraspis-xdp", "pyraspisd", "pyraspis-capture")]
    assert not [c for c in host["calls"] if "pyraspis-ids" in c]
    out = capsys.readouterr().out
    assert "pyraspis-ids       not installed" in out
    assert "alerts are read from /var/log/suricata/eve.json" in out
    assert "not fully stopped" not in out


def test_practice_start_shows_why_systemctl_failed(host, capsys):
    host["complaint"] = "Failed to stop pyraspisd.service: Access denied"
    assert practice.start("lab") == 1
    out = capsys.readouterr().out
    assert "[!] systemctl stop: Failed to stop pyraspisd.service: Access denied" in out
    assert "not fully stopped: pyraspis-xdp, pyraspisd, pyraspis-capture" in out


def test_practice_end_does_not_want_a_missing_unit_to_run(host, capsys):
    assert practice.start("lab") == 0
    host["calls"].clear()
    assert practice.end() == 0
    assert ("start", "pyraspisd") in host["calls"]
    assert not [c for c in host["calls"] if "pyraspis-ids" in c]
    out = capsys.readouterr().out
    assert "[OK] services: pyraspis-xdp active, pyraspisd active, pyraspis-ids not installed" in out
    assert "[!!]" not in out


def test_with_snort_installed_nothing_changes(host):
    host["known"].add("pyraspis-ids")
    host["up"]["pyraspis-ids"] = "active"
    assert practice.start("lab") == 0
    assert ("stop", "pyraspis-xdp", "pyraspis-ids", "pyraspisd", "pyraspis-capture") in host["calls"]


def test_pyraspis_start_and_stop_name_only_installed_units(monkeypatch):
    ran = []

    def run(cmd, **kw):
        ran.append(cmd)
        out = "not-found\n" if cmd[1] == "is-enabled" and cmd[2] == "pyraspis-ids" else "enabled\n"
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(config, "WINDOWS", False)
    monkeypatch.setattr(ctl.subprocess, "run", run)
    ctl.stop_all()
    ctl.start_all()
    assert ["systemctl", "stop", "pyraspisd", "pyraspis-xdp", "pyraspis-capture"] in ran
    assert ["systemctl", "start", "pyraspisd", "pyraspis-xdp", "pyraspis-capture"] in ran


def test_start_report_says_not_installed_instead_of_a_warning():
    states = {"pyraspisd": "active", "pyraspis-ids": "not installed", "pyraspis-xdp": "active", "pyraspis-capture": "active"}
    text = ctl.start_report(states, None)
    assert "    pyraspis-ids not installed" in text
    assert "journalctl -u pyraspis-ids" not in text
