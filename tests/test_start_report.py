"""`pyraspis start` names what really started. Before rc47 it listed all four
services even when the capture unit was skipped because collection is paused."""
from pyraspis import ctl

UP = {u: "active" for u in ctl.UNITS}


def test_all_four_started():
    assert ctl.start_report(UP, None) == "[+] Pyraspis started (pyraspisd, pyraspis-ids, pyraspis-xdp, pyraspis-capture)"


def test_capture_skipped_because_collection_is_paused():
    out = ctl.start_report(dict(UP, **{"pyraspis-capture": "inactive"}), "exam-week")
    first, second = out.split("\n")
    assert first == "[+] Pyraspis started (pyraspisd, pyraspis-ids, pyraspis-xdp)"
    assert "pyraspis-capture not started: training-data collection is paused (exam-week)" in second
    assert "sudo pyraspis resume" in second


def test_a_unit_that_failed_is_pointed_at_its_log():
    out = ctl.start_report(dict(UP, **{"pyraspis-ids": "failed", "pyraspis-capture": "inactive"}), None)
    assert "[+] Pyraspis started (pyraspisd, pyraspis-xdp)" in out
    assert "[!] pyraspis-ids is failed: sudo journalctl -u pyraspis-ids -n 20 --no-pager" in out
    assert "[!] pyraspis-capture is inactive" in out          # not paused: no excuse for it


def test_nothing_started():
    out = ctl.start_report({}, None)
    assert out.startswith("[x] no Pyraspis service is running")
    assert out.count("is unknown") == 4
