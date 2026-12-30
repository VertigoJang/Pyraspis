# The collecting host and its client

Reference copies of what runs beside pyraspisd on the mini PC that collects
(Debian 13) and on the laptop that talks to it. The install scripts install
nothing of this; the copies are for reading and for setting up a second host.
Addresses are examples (192.0.2.0/24): put your own in before use. Certificates,
keys and notification settings are not in the repository.

| here | on the host | what it does |
|---|---|---|
| `systemd/srv-autodeploy.*`, `sbin/srv-autodeploy` | `/etc/systemd/system`, `/usr/local/sbin` | every 30 minutes: fetch main, run the tests in a second clone, fast-forward, restart pyraspisd, roll back if it does not stay up. `/etc/srv-autodeploy.hold` stops it |
| `systemd/srv-suricata-update.*`, `sbin/srv-suricata-update` | same | once a day: new Suricata rules, a reload when they changed |
| `systemd/srv-quality.*` | `/etc/systemd/system` | every night: `pyraspis quality` for yesterday |
| `systemd/srv-ef-probe.*`, `sbin/srv-ef-probe` | as the first row | every 2 minutes: a log line when EF-marked packets stop getting out |
| `systemd/srv-wifi-watchdog.*`, `sbin/srv-wifi-watchdog` | as the first row | every 2 minutes: reconnects Wi-Fi when the gateway does not answer |
| `systemd/srv-gen-*.service`, `bin/srv-gen-https`, `bin/srv-gen-udp` | `/etc/systemd/system`, `/usr/local/bin` | targets for benign traffic: static files on 8080 and on 8443 (TLS), UDP answers on 8053 |
| `logrotate/*` | `/etc/logrotate.d` | 1 MB, three old files, for the four logs |
| `client/srv-gen.py`, `client/srv-gen.service` | `~/.local/bin`, `~/.config/systemd/user` | the laptop's generator of benign connections to those targets (`SRV_GEN_HOST`, `SRV_GEN_NET`) |
