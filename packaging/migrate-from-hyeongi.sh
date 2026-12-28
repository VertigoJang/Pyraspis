#!/usr/bin/env bash
# migrate-from-hyeongi.sh: move an installation made under the old name (hyeongi,
# up to 3.0.0rc80) to the names Pyraspis uses from 3.0.0rc81. Run it once, from the
# renamed checkout:
#
#   sudo bash packaging/migrate-from-hyeongi.sh [--capture-gb N]
#
# It stops and removes the old units (hyeongid, hyeongi-capture, hyeongi-xdp,
# hyeongi-ids; their drop-in folders go to the new unit names), the old nft tables and
# XDP pins, and the old commands; moves
# /etc/hyeongi, /var/lib/hyeongi and /var/log/hyeongi to /etc/pyraspis,
# /var/lib/pyraspis and /var/log/pyraspis (the config becomes pyraspis.yaml, with the
# old name rewritten in it and a copy kept as pyraspis.yaml.before-rename); renames
# the capture account hyeongi-cap to pyraspis-cap; then runs the installers of this
# checkout for the units that were installed. Collected data and the model are kept.
# Refuses during practice mode, and when the new folders are already there.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo." >&2; exit 1; }
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
OLD=hyeongi; NEW=pyraspis; SYS=/etc/systemd/system
GB=""
[[ "${1:-}" == "--capture-gb" ]] && GB="$2"
[[ -d /etc/$OLD ]] || { echo "nothing to move: /etc/$OLD is not there." >&2; exit 1; }
for d in /etc/$NEW /var/lib/$NEW /var/log/$NEW; do
  [[ -e $d ]] && { echo "$d is already there: not touching anything." >&2; exit 1; }
done
[[ -e /var/lib/$OLD/practice.json ]] && { echo "practice mode is on: end it first (sudo $OLD practice end)." >&2; exit 1; }

had() { [[ -f $SYS/$1.service ]]; }
HAD_D=0; HAD_C=0; HAD_X=0
had ${OLD}d && HAD_D=1; had $OLD-capture && HAD_C=1; had $OLD-xdp && HAD_X=1
CAP_IF=""; (( HAD_C )) && CAP_IF="$(sed -n 's/.*tcpdump -i \([^ ]*\) .*/\1/p' $SYS/$OLD-capture.service | head -n 1)"
XDP_IF=""; XDP_MODE=generic
if (( HAD_X )); then
  XDP_IF="$(sed -n '/^xdp:/,/^[^ ]/s/^  iface: *\([^ #]*\).*/\1/p' /etc/$OLD/$OLD.yaml | head -n 1)"
  XDP_MODE="$(sed -n '/^xdp:/,/^[^ ]/s/^  mode: *\([^ #]*\).*/\1/p' /etc/$OLD/$OLD.yaml | head -n 1)"
fi

echo "[1] stopping and removing the old units"
for u in ${OLD}d $OLD-capture $OLD-ids $OLD-xdp; do
  had $u && { systemctl disable --now $u 2>/dev/null || true; }
done
rm -f $SYS/${OLD}d.service $SYS/$OLD-*.service $SYS/${OLD}d.service.bak* $SYS/$OLD-*.service.bak*
for d in $SYS/${OLD}d.service.d $SYS/$OLD-*.service.d; do      # drop-ins follow their unit to its new name
  [[ -d $d ]] || continue
  n="$(basename "$d")"; n="${n/${OLD}d/${NEW}d}"; n="${n/$OLD/$NEW}"
  mv "$d" "$SYS/$n"
  find "$SYS/$n" -type f -exec sed -i -E -e "s/(ollama-hold@)$OLD|$OLD(debian|-debian|pc)/\1@@KEEP@@\2/g" -e "s/${OLD}d/${NEW}d/g; s/$OLD/$NEW/g" -e "s/@@KEEP@@/$OLD/g" {} +
  echo "    drop-ins: $(basename "$d") -> $n"
done
systemctl daemon-reload
for fam in ip ip6; do nft delete table $fam $OLD 2>/dev/null || true; done
[[ -d /sys/fs/bpf/$OLD ]] && rm -rf /sys/fs/bpf/$OLD
rm -f /run/$OLD-xdp.iface
for l in $OLD ${OLD}d $NEW; do [[ -L /usr/local/bin/$l ]] && rm -f /usr/local/bin/$l; done

echo "[2] moving the folders"
if id $OLD-cap >/dev/null 2>&1; then
  usermod -l $NEW-cap -d /home/$NEW-cap $OLD-cap
  getent group $OLD-cap >/dev/null && groupmod -n $NEW-cap $OLD-cap
  echo "    account $OLD-cap -> $NEW-cap"
fi
mv /etc/$OLD /etc/$NEW
mv /etc/$NEW/$OLD.yaml /etc/$NEW/$NEW.yaml
for f in /etc/$NEW/$OLD.yaml.*; do [[ -e $f ]] && mv "$f" "/etc/$NEW/$NEW.yaml.${f##*.yaml.}"; done
cp -p /etc/$NEW/$NEW.yaml /etc/$NEW/$NEW.yaml.before-rename
sed -i -E -e "s/(ollama-hold@)$OLD|$OLD(debian|-debian|pc)/\1@@KEEP@@\2/g" -e "s/${OLD}d/${NEW}d/g; s/$OLD/$NEW/g; s/HYEONGI/Pyraspis/g" \
       -e "s/@@KEEP@@/$OLD/g" /etc/$NEW/$NEW.yaml
for d in /var/lib /var/log; do [[ -d $d/$OLD ]] && mv $d/$OLD $d/$NEW; done
for f in /etc/apparmor.d/local/usr.bin.tcpdump /etc/apparmor.d/local/usr.sbin.tcpdump; do
  [[ -f $f ]] && sed -i "\|^/var/lib/$OLD/|d" $f
done
echo "    /etc/$NEW  /var/lib/$NEW$([[ -d /var/log/$NEW ]] && echo "  /var/log/$NEW")"

echo "[3] installing the units of this checkout"
(( HAD_X )) && bash "$HERE/install-xdp.sh" ${XDP_IF:+--iface "$XDP_IF"} --mode "${XDP_MODE:-generic}"
(( HAD_D )) && bash "$HERE/install-services.sh"
if (( HAD_C )); then
  if [[ -n "$GB" ]]; then PYRASPIS_CAPTURE_GB="$GB" bash "$HERE/install-capture.sh" $CAP_IF; else bash "$HERE/install-capture.sh" $CAP_IF; fi
fi
echo
echo "moved. Left for you:"
echo "  - the app menu entries are per user:  bash packaging/install-desktop.sh   (and remove ~/.local/share/applications/$OLD*.desktop)"
echo "  - scripts of your own that call '$OLD', '${OLD}d' or the old paths"
