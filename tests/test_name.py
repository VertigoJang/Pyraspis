"""One name everywhere: Pyraspis (rc81). The old name stays in the history and in the
script that moves an old installation, nowhere else."""
import os, re, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAGLINE = "AI Firewall for Your Host: Detect, Block, Review"
OLD = "hye" + "ongi"
ALLOWED = {"CHANGELOG.md", "docs/linux.md", "packaging/migrate-from-%s.sh" % OLD}     # history, how to move, the mover
KEPT = [OLD + "debian", OLD + "-debian", OLD + "pc", "ollama-hold@" + OLD]   # a host, an account, an alias, a shared unit


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def tracked():
    return subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True).stdout.split()


def test_the_old_name_is_only_where_it_is_meant_to_be():
    files = tracked()
    if not files:
        return                                   # not a git checkout (an unpacked archive)
    left = []
    for f in files:
        if f in ALLOWED or f == "README.md":
            continue
        if OLD in f.lower():
            left.append(f)
            continue
        try:
            text = read(f)
        except (UnicodeDecodeError, OSError):
            continue
        for k in KEPT:
            text = text.replace(k, "")
        left += ["%s:%d" % (f, n) for n, line in enumerate(text.split("\n"), 1) if OLD in line.lower()]
    assert left == []
    assert len(re.findall(OLD, read("README.md"), re.I)) == 3     # one sentence: the old name, twice, and the script


def test_the_banner_is_the_same_in_the_file_the_launcher_and_the_picture_script():
    lines = read("assets", "pyraspis-banner.txt").splitlines()
    assert len(lines) == 7 and lines[6].strip() == TAGLINE and max(map(len, lines[:6])) == 61
    for text in (read("bin", "pyraspis"), read("assets", "make_banner.py")):
        assert all(l[1:] in text for l in lines)


def test_one_command_and_the_names_people_see():
    menu = subprocess.run(["bash", os.path.join(ROOT, "bin", "pyraspis"), "help"], capture_output=True, text=True,
                          env=dict(os.environ, NO_COLOR="1"))
    assert menu.returncode == 0 and "pyraspis <command> [options]\n" in menu.stdout
    assert sorted(os.listdir(os.path.join(ROOT, "bin"))) == ["pyraspis", "pyraspisd"]
    gui = read("pyraspis", "gui.py")
    assert 'self.setWindowTitle("Pyraspis")' in gui and 'QLabel("Pyraspis")' in gui
    assert "\nName=Pyraspis\n" in read("packaging", "pyraspis.desktop")
    from pyraspis import triage
    assert [triage.TEXT[k]["title"] for k in ("Korean", "English")] == ["# Pyraspis 검토 보고서", "# Pyraspis triage report"]


def test_what_runs_has_the_new_name():
    for f in ("pyraspisd.service", "pyraspis-capture.service", "pyraspis-xdp.service", "pyraspis.example.yaml"):
        assert os.path.exists(os.path.join(ROOT, "packaging", f))
    assert "/etc/pyraspis/pyraspis.yaml" in read("pyraspis", "config.py")
    from pyraspis import blocklist, collect, xdp
    assert (blocklist.TABLE, collect.DATA, xdp.PIN_DIR) == ("pyraspis", "/var/lib/pyraspis", "/sys/fs/bpf/pyraspis")


def test_the_script_that_moves_an_old_installation():
    p = os.path.join(ROOT, "packaging", "migrate-from-%s.sh" % OLD)
    assert subprocess.run(["bash", "-n", p]).returncode == 0 and os.access(p, os.X_OK)
    s = read("packaging", "migrate-from-%s.sh" % OLD)
    order = [s.index(x) for x in ("practice.json", "disable --now", "mv /etc/$OLD /etc/$NEW", "install-xdp.sh\"", "install-services.sh\"", "install-capture.sh\"")]
    assert order == sorted(order)                # refuse first; stop; move; then XDP before the daemon, capture last
    assert "service.d" in s and "$SYS/${OLD}d.service*" not in s       # drop-in folders are moved, not handed to rm
