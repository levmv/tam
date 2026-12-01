#!/bin/sh
# Run in a disposable systemd VM as root, with a prepared node in /var/lib/tam
# and an authorized mesh peer running the previous build.
set -eu

previous=${1:?usage: upgrade.sh PREVIOUS_BINARY NEW_BINARY PEER_MESH_ADDRESS}
new=${2:?missing new binary}
peer=${3:?missing peer mesh address}
installed=/usr/local/bin/tam

test "$(id -u)" -eq 0
test ! -e "$installed"
test -x "$previous"
test -x "$new"
if cmp -s "$previous" "$new"; then
    echo "Expected two different builds" >&2
    exit 1
fi
artifacts=$(mktemp -d)
trap 'rm -r -- "$artifacts"' EXIT

check_traffic() {
    attempt=0
    until ping -n -I tam0 -c 1 -W 1 "$peer"; do
        attempt=$((attempt + 1))
        test "$attempt" -lt 10 || return 1
        sleep .2
    done
}

"$previous" install
check_traffic
old_pid=$(systemctl show -p MainPID --value tam.service)
cmp -s "$previous" "/proc/$old_pid/exe"
identity=/var/lib/tam/node.secret
if [ ! -f "$identity" ]; then
    identity=/var/lib/tam/join.prepare
fi
key_digest=$(sha256sum "$identity")
"$installed" roster export > "$artifacts/roster-before"

"$new" install
new_pid=$(systemctl show -p MainPID --value tam.service)
test "$new_pid" != "$old_pid"
cmp -s "$new" "$installed"
cmp -s "$new" "/proc/$new_pid/exe"
test "$(sha256sum "$identity")" = "$key_digest"
"$installed" roster export > "$artifacts/roster-after"
cmp -s "$artifacts/roster-before" "$artifacts/roster-after"
check_traffic

"$new" install
test "$(systemctl show -p MainPID --value tam.service)" = "$new_pid"
echo "Upgrade test passed"
