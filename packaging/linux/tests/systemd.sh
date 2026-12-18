#!/usr/bin/env bash
# Installs the service as the systemd unit on this machine with
# `ubc-vpn-service install`, as the Linux packages will, and checks the
# whole life of it: running, claimed by its first user and closed to
# others, reinstalled, connected through a real gateway under the hardened
# unit, stopped, and removed. Says "RAN: <name>" after each check that
# passed; the workflow requires every name in .github/ran/systemd/linux.
#
# Only for a throwaway CI runner, where systemd is PID 1: it installs a root
# service, adds a network namespace, a veth pair and a line to /etc/hosts,
# may link /etc/resolv.conf to systemd-resolved's stub, and starts ocserv as
# root. The workflow sets UBC_VPN_TEST_THROWAWAY_MACHINE
# on GitHub's own Ubuntu 22.04 runners only. Never run it on a machine that
# is kept, or one with UBC VPN installed.
#
# Usage: systemd.sh <folder>
#   The folder is made for the test's own files: the gateway's throwaway
#   key, its configuration and log, the policy and the client's settings.
# Needs:
#   - the release service and client, and libopenconnect.so.5, root's, in
#     /opt/UBC VPN/resources/bin, where the unit starts the service;
#   - ocserv installed by native/linux/test-packages.sh, its own service off;
#   - passwordless sudo.
set -euo pipefail

fail() { echo "error: $*" >&2; exit 1; }
# In one write and on a line of its own: the workflow requires the whole line.
ran() { printf '\nRAN: %s\n' "$1"; }

[ $# -eq 1 ] || fail "usage: systemd.sh <folder>"
[ "${UBC_VPN_TEST_THROWAWAY_MACHINE:-}" = 1 ] || fail "only for a throwaway CI runner"
[ -d /run/systemd/system ] || fail "systemd is not running"
grep -q '^DISTRIB_CODENAME=jammy$' /etc/lsb-release || fail "this is not Ubuntu 22.04"
mkdir "$1"
work=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)

BIN="/opt/UBC VPN/resources/bin"
SERVICE="$BIN/ubc-vpn-service"
CLIENT="$BIN/ubc-vpn"
UNIT=/etc/systemd/system/ubc-vpn.service
WANTS=/etc/systemd/system/multi-user.target.wants/ubc-vpn.service
POLICY_DIR=/etc/ubc-vpn
STATE_DIR=/var/lib/ubc-vpn
SOCKET=/run/ubc-vpn/service.sock
# The routes' protocol number, LINUX_ROUTE_PROTOCOL.
PROTOCOL=181
# The gateway: in a namespace of its own behind a veth pair, so the service
# reaches it as it would a real one, through a network interface. The
# addresses are from the documentation range.
NAMESPACE=uvt-gateway
GATEWAY=192.0.2.1
HOST_SIDE=192.0.2.2
# The account the gateway knows, made up. connect.py answers with it.
TEST_USER=someone
TEST_PASSWORD=not-a-real-password

[ -x "$SERVICE" ] && [ -x "$CLIENT" ] || fail "no service and client in $BIN"
[ ! -e "$UNIT" ] && [ ! -e "$POLICY_DIR" ] && [ ! -e "$STATE_DIR" ] || fail "UBC VPN is installed here"

# The owner's and anyone else's view, as the CLI runs for each: nothing of
# this script's environment, and settings in the test's own folder.
client() {
    env -i HOME="$HOME" PATH=/usr/bin:/bin XDG_CONFIG_HOME="$work/config" "$CLIENT" "$@"
}
connect() {
    env -i HOME="$HOME" PATH=/usr/bin:/bin XDG_CONFIG_HOME="$work/config" \
        /usr/bin/python3 -I "$here/connect.py" "$CLIENT"
}
stranger() {
    sudo -u nobody env -i HOME=/nonexistent PATH=/usr/bin:/bin "$CLIENT" "$@"
}
run_service() {
    sudo /usr/bin/env -i "$SERVICE" "$@"
}
install_service() {
    run_service install --policy "$work/policy.json" "$@"
}
owner_and_mode() {
    sudo stat -c '%u:%g %a' "$1"
}
active() {
    systemctl is-active ubc-vpn.service || true
}
main_pid() {
    systemctl show -p MainPID --value ubc-vpn.service
}
# Waits up to <seconds> for <command> to succeed, or fails naming <what>.
within() {
    local limit=$1 what=$2
    shift 2
    for _ in $(seq $((limit * 5))); do
        if "$@"; then return 0; fi
        sleep 0.2
    done
    fail "$what"
}
# What ocserv logged, to its standard error and to syslog, with its passwords,
# its TLS chatter and anything as long as a cookie left out, as in engine.yml,
# though its account is made up.
ocserv_log() {
    { sudo cat "$work/ocserv.log"; sudo journalctl --no-pager -o short-precise -t ocserv; } |
        grep -viE 'password' | grep -vE 'TLS\[' |
        sed -E 's/[A-Za-z0-9+\/=_-]{16,}/[hidden]/g' | tail -n 100 || true
}
# Everything that could say why a connect the service took did not come up.
# The service's log is its own, already cleaned of secrets.
why_not_connected() {
    local pid task
    echo "--- why the service did not connect ---"
    echo "client status:"
    client status 2>&1 || true
    echo "client diagnostics:"
    client diagnostics 2>&1 || true
    echo "the service's log:"
    client logs --json 2>&1 || true
    echo "the service's threads, as state, what each waits in, and its name:"
    pid=$(main_pid)
    for task in "/proc/$pid/task/"*; do
        sudo sh -c "cut -d' ' -f3 '$task/stat'; cat '$task/wchan'; echo; cat '$task/comm'" 2>&1 |
            paste -s -d' ' || true
    done
    echo "the links, routes and connections:"
    ip -o link show || true
    ip -4 route show table all || true
    sudo ss -tnp || true
    echo "systemd-resolved is $(systemctl is-active systemd-resolved.service || true)," \
        "resolv.conf mode $(resolv_conf_mode || true)"
    ls -l /etc/resolv.conf || true
    echo "the service's journal:"
    journalctl -u ubc-vpn.service -o short-precise --no-pager | tail -n 50 || true
    echo "ocserv's log:"
    ocserv_log
    echo "--- end ---"
}
# Waits up to a minute for the connect just asked for, saying each state it
# sees and when, and everything known if it does not come.
wait_connected() {
    local seen="" now
    for _ in $(seq $((60 * 5))); do
        now=$(client status 2>&1 || true)
        if [ "$now" != "$seen" ]; then
            echo "$(date -u +%H:%M:%S.%3N) status: $now"
            seen=$now
        fi
        if printf '%s\n' "$now" | grep -q '^Connected (ubcvpn'; then return 0; fi
        # A connect that failed stays failed: nothing is retried.
        case "$now" in Failed:* | "Login needed"*) break ;; esac
        sleep 0.2
    done
    why_not_connected
    fail "the service did not connect"
}
# Whether programs ask systemd-resolved, as resolved itself says, such as
# s "stub".
resolv_conf_mode() {
    busctl get-property org.freedesktop.resolve1 /org/freedesktop/resolve1 \
        org.freedesktop.resolve1.Manager ResolvConfMode
}
tunnel_links() {
    ip -o link show | grep -o 'ubcvpn[0-9]*' || true
}
# Every route of the product's, in every table, and any to the chosen subnet.
our_routes() {
    ip -4 route show table all proto "$PROTOCOL"
    ip -6 route show table all proto "$PROTOCOL"
    ip -4 route show table all 198.19.0.0/16
}
set_tunnel() {
    echo "{\"mode\":\"$1\"}" | client settings set-tunnel --json
}
# Looks a name up, which nothing answers, and says where it was asked: the
# gateway's end of the tunnel, the runner's own network, or both.
asked_where() {
    timeout 8 resolvectl query -4 --cache=no "$1" > /dev/null 2>&1 || true
    sleep 1
    local where=""
    if grep -qxF "$1" "$work/dns-gateway.txt"; then where="gateway"; fi
    if grep -qxF "$1" "$work/dns-network.txt"; then where="$where network"; fi
    echo "${where# }"
}
# Asks the server $2 about the name $1 itself, over UDP, as a program with a
# resolver of its own does, past systemd-resolved. True if the question left
# by the runner's own network.
asked_directly() {
    /usr/bin/python3 -I -c '
import socket, sys
name, server = sys.argv[1], sys.argv[2]
labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
question = bytes.fromhex("1234010000010000000000") + b"\0" + labels + b"\0\0\1\0\1"
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    try:
        sender.sendto(question, (server, 53))
    except OSError as e:
        print(f"refused: {e}")
' "$1" "$2"
    sleep 1
    grep -qxF "$1" "$work/dns-network.txt"
}
stopped_lines() {
    journalctl -u ubc-vpn.service -o cat --no-pager | grep -c ' has stopped$' || true
}
nothing_runs() {
    ! pgrep -x ubc-vpn-service > /dev/null
}

# --- What programs ask ------------------------------------------------------

# The service refuses split DNS where programs do not ask systemd-resolved.
# Most of GitHub's runners link resolv.conf to its stub, but some have a plain
# file, which it counts as foreign, as the platform crate's DNS tests also find.
# The connect below would rightly fail there, so a runner like that is made like
# the others. The stub answers the runner's own lookups as before.
echo "resolv.conf mode: $(resolv_conf_mode)"
case "$(resolv_conf_mode)" in
's "stub"' | 's "static"') ;;
*)
    sudo ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    [ "$(resolv_conf_mode)" = 's "stub"' ] || fail "resolv.conf mode: $(resolv_conf_mode)"
    echo "resolv.conf linked to the stub"
    ;;
esac

# --- The gateway ------------------------------------------------------------

cd "$work"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vpn.example.test" \
    -addext "subjectAltName=DNS:vpn.example.test" -keyout key.pem -out cert.pem 2> /dev/null
pin=$(openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
    openssl dgst -sha256 -binary | base64)
printf '{"gateway":"vpn.example.test","pins":["pin-sha256:%s"]}\n' "$pin" > policy.json
printf '%s\n%s\n' "$TEST_PASSWORD" "$TEST_PASSWORD" | ocpasswd -c "$work/ocpasswd" "$TEST_USER"

sudo ip netns add "$NAMESPACE"
sudo ip link add uvt-gw0 type veth peer name uvt-gw1
sudo ip link set uvt-gw1 netns "$NAMESPACE"
sudo ip addr add "$HOST_SIDE/24" dev uvt-gw0
sudo ip link set uvt-gw0 up
sudo ip netns exec "$NAMESPACE" ip addr add "$GATEWAY/24" dev uvt-gw1
sudo ip netns exec "$NAMESPACE" ip link set uvt-gw1 up
sudo ip netns exec "$NAMESPACE" ip link set lo up
echo "$GATEWAY vpn.example.test" | sudo tee -a /etc/hosts > /dev/null

# As tests/ocserv/start.sh in the engine sets it up, on the gateway's
# address and port 443. Its device is not named like the product's.
cat > ocserv.conf <<EOF
auth = "plain[passwd=$work/ocpasswd]"
listen-host = $GATEWAY
tcp-port = 443
run-as-user = nobody
run-as-group = nogroup
socket-file = /run/ubc-vpn-test-systemd-ocserv.socket
pid-file = /run/ubc-vpn-test-systemd-ocserv.pid
server-cert = $work/cert.pem
server-key = $work/key.pem
max-clients = 8
max-same-clients = 8
keepalive = 32400
dpd = 90
mobile-dpd = 1800
try-mtu-discovery = false
cookie-timeout = 300
deny-roaming = false
rekey-time = 172800
rekey-method = ssl
use-occtl = false
device = uvtgw
predictable-ips = true
ipv4-network = 198.18.0.0
ipv4-netmask = 255.255.255.0
dns = 198.18.0.1
route = 198.19.0.0/255.255.0.0
mtu = 1400
cisco-client-compat = true
EOF
# shellcheck disable=SC2024 # the log is meant to be this user's own
sudo ip netns exec "$NAMESPACE" ocserv --foreground --config "$work/ocserv.conf" > ocserv.log 2>&1 &
gateway_listens() {
    /usr/bin/python3 -I -c "import socket; socket.create_connection(('$GATEWAY', 443), 1)" 2> /dev/null
}
within 20 "ocserv did not start" gateway_listens
echo "ocserv listens on $GATEWAY:443"

# --- 1. Install -------------------------------------------------------------

install_service --fresh
[ "$(owner_and_mode "$UNIT")" = "0:0 644" ] || fail "the unit is $(owner_and_mode "$UNIT")"
cmp "$UNIT" "$repo/packaging/linux/ubc-vpn.service"
[ "$(owner_and_mode "$POLICY_DIR")" = "0:0 755" ] || fail "the policy folder"
[ "$(owner_and_mode "$POLICY_DIR/policy.json")" = "0:0 644" ] || fail "the policy"
cmp "$POLICY_DIR/policy.json" policy.json
[ "$(owner_and_mode "$STATE_DIR")" = "0:0 700" ] || fail "the state folder"
ran "install"

# --- 2. The unit runs, as the unit says -------------------------------------

[ "$(active)" = active ] || fail "the unit is $(active)"
[ "$(systemctl is-enabled ubc-vpn.service)" = enabled ] || fail "the unit is not enabled"
[ -L "$WANTS" ] || fail "the unit does not start with the system"
pid=$(main_pid)
[ "$pid" -gt 0 ] || fail "no main process"
[ "$(sudo readlink "/proc/$pid/exe")" = "$SERVICE" ] || fail "the unit runs another program"
[ "$(owner_and_mode /run/ubc-vpn)" = "0:0 755" ] || fail "the runtime folder"
sudo test -S "$SOCKET" || fail "nothing listens"
# What systemd applied: CAP_CHOWN (0) and CAP_NET_ADMIN (12) alone, and no
# new privileges.
sudo grep -qx $'CapBnd:\t0000000000001001' "/proc/$pid/status" || fail "the capabilities"
sudo grep -qx $'NoNewPrivs:\t1' "/proc/$pid/status" || fail "new privileges are allowed"
ran "running"

# --- 3. The first user to ask owns it ---------------------------------------

[ "$(client status)" = Disconnected ] || fail "status: $(client status)"
[ "$(sudo stat -c '%u %a' "$SOCKET")" = "$(id -u) 600" ] || fail "the socket is $(sudo stat -c '%u %a' "$SOCKET")"
ran "owner"

# --- 4. Anyone else is refused ----------------------------------------------

status=0
stranger status > stranger.txt 2>&1 || status=$?
cat stranger.txt
[ "$status" = 5 ] || fail "another user was not refused as not the owner (status $status)"
[ "$(client status)" = Disconnected ] || fail "the owner lost it"
ran "stranger refused"

# --- 5. Installing again keeps the owner ------------------------------------

state=$(sudo sha256sum "$STATE_DIR/state.json")
before=$(main_pid)
install_service
[ "$(sudo sha256sum "$STATE_DIR/state.json")" = "$state" ] || fail "an update changed state.json"
[ "$(main_pid)" != "$before" ] || fail "an update did not start the service again"
# A fresh install after an update that failed and was undone keeps it too.
install_service --fresh
[ "$(sudo sha256sum "$STATE_DIR/state.json")" = "$state" ] || fail "a fresh install reset the owner"
[ "$(active)" = active ] || fail "the unit is $(active)"
[ "$(client status)" = Disconnected ] || fail "the owner lost it"
status=0
stranger status > /dev/null 2>&1 || status=$?
[ "$status" = 5 ] || fail "another user was not refused after the install"
ran "reinstall keeps state"

# --- 6. A tunnel device, under the hardened unit ----------------------------

echo '{"subnets":["198.19.0.0/16"],"dns_domains":["dept.example.test"]}' |
    client settings set-routes --json
connect || fail "the connect was refused"
wait_connected
client status
link=$(tunnel_links | head -n 1)
[ -n "$link" ] || fail "no tunnel device"
ip -4 route show 198.19.0.0/16 | grep -q "dev $link" || fail "the subnet is not routed into $link"
resolvectl domain "$link" | grep -q 'dept.example.test' || fail "no split DNS on $link"
# The device is the service's own, opened inside the unit.
pid=$(main_pid)
sudo find "/proc/$pid/fd" -lname /dev/net/tun | grep -q . || fail "the service holds no tun device"
ran "device under the unit"

# --- 7. Stopping removes everything it applied ------------------------------

stops=$(stopped_lines)
sudo systemctl stop ubc-vpn.service
[ "$(active)" = inactive ] || fail "the unit is $(active)"
[ -z "$(tunnel_links)" ] || fail "a tunnel device is left: $(tunnel_links)"
[ -z "$(our_routes)" ] || fail "routes are left: $(our_routes)"
[ ! -e /run/ubc-vpn ] || fail "the runtime folder is left"
# It ended by itself, after its teardown, and was not killed.
[ "$(stopped_lines)" -gt "$stops" ] || fail "the service did not stop by itself"
sudo systemctl start ubc-vpn.service
within 60 "the service did not start again" sudo test -S "$SOCKET"
ran "stop tears down"

# --- 7a. The clean-up refuses while the service runs ------------------------

# A route of the product's, as a run in full mode applies its IPv6 block.
LEFT=2001:db8:5::/48
left_one() {
    ip -6 route show table all proto "$PROTOCOL" | grep -qF "$LEFT"
}
# Run by hand as root, with every right, while the service runs: it must
# refuse, and take nothing from under the service.
sudo ip -6 route replace unreachable "$LEFT" proto "$PROTOCOL" metric 1
left_one || fail "the route was not added"
refused=0
said=$(sudo "$SERVICE" clean-up 2>&1) || refused=1
echo "$said"
[ "$refused" = 1 ] || fail "the clean-up ran while the service runs"
echo "$said" | grep -qF "the service is running" || fail "the clean-up did not say why"
left_one || fail "the clean-up removed a route from under the service"
[ "$(active)" = active ] || fail "the unit is $(active)"
sudo ip -6 route del unreachable "$LEFT" proto "$PROTOCOL" metric 1
ran "clean-up refused while running"

# --- 7b. A crash at every start leaves nothing applied ----------------------

# Killed until systemd stops restarting it. Before each kill the route is
# left, as a crash in full mode leaves its IPv6 block: each start removes
# the one before, so only the clean-up once the service has stopped for good
# can remove the last.
# Between a kill and its restart the unit is "activating"; once systemd has
# given up it is "failed". Its result stays the kill's ("signal").
given_up() {
    [ "$(active)" = failed ]
}
restarted_or_given_up() {
    local pid
    pid=$(main_pid)
    given_up || { [ "$(active)" = active ] && [ "$pid" != 0 ] && [ "$pid" != "$1" ]; }
}
# Earlier starts in this test would count towards the limit.
sudo systemctl reset-failed ubc-vpn.service
kills=0
while ! given_up; do
    [ "$kills" -lt 6 ] || fail "systemd kept restarting the service"
    pid=$(main_pid)
    sudo ip -6 route replace unreachable "$LEFT" proto "$PROTOCOL" metric 1
    left_one || fail "the route was not left"
    sudo kill -KILL "$pid"
    kills=$((kills + 1))
    within 30 "the service neither restarted nor stopped for good" restarted_or_given_up "$pid"
done
echo "systemd gave up after $kills kills"
# At least one restart came between: otherwise the start-up, not the
# clean-up, could be what removed the routes left before.
[ "$kills" -ge 2 ] || fail "systemd gave up after $kills kill"
[ "$(active)" = failed ] || fail "the unit is $(active)"
! left_one || fail "the route left before the last kill is still there"
[ -z "$(tunnel_links)" ] || fail "a tunnel device is left: $(tunnel_links)"
sudo systemctl reset-failed ubc-vpn.service
sudo systemctl start ubc-vpn.service
within 60 "the service did not start again" sudo test -S "$SOCKET"
ran "crash loop cleans up"

# --- 7c. Full tunnel --------------------------------------------------------

# While it is on, the runner's own connections go into the tunnel, whose far
# end leads nowhere, so each part keeps it for a few seconds.
network=$(ip -4 route show default | awk '{print $5; exit}')
router=$(ip -4 route show default | awk '{print $3; exit}')
connect || fail "the connect was refused"
wait_connected
link=$(tunnel_links | head -n 1)
far=$(sudo ip netns exec "$NAMESPACE" ip -o link show | grep -o 'uvtgw[0-9]*' | head -n 1)
[ -n "$link" ] && [ -n "$far" ] || fail "no tunnel device"
sudo ip netns exec "$NAMESPACE" /usr/bin/python3 -I "$here/dns_watch.py" "$far" > dns-gateway.txt &
sudo /usr/bin/python3 -I "$here/dns_watch.py" "$network" > dns-network.txt &
within 10 "the DNS watchers did not start" grep -q watching dns-gateway.txt
within 10 "the DNS watchers did not start" grep -q watching dns-network.txt
[ "$(asked_where before.example)" = network ] || fail "split: asked at $(asked_where before2.example)"
# With no block, a program that asks the router itself is seen leaving, so
# what full mode's block refuses below would be seen.
asked_directly before-direct.example "$router" || fail "a question to the router itself was not seen"

set_tunnel full > full.txt || { cat full.txt; why_not_connected; fail "the switch to full"; }
in_full=$(client status)
to_far=$(ip -4 route get 198.51.100.9)
to_router=$(ip -4 route get "$router")
v6=$(ip -6 route get 2001:db8::1 2>&1) && v6="taken: $v6"
domains=$(resolvectl domain "$link")
where=$(asked_where full.example)
direct=blocked
asked_directly full-direct.example "$router" && direct=left
set_tunnel split > split.txt || { cat split.txt; why_not_connected; fail "the switch to split"; }
echo "$in_full"
printf '%s\n' "$to_far" "$to_router" "$v6" "$domains" "asked at: $where" "asked directly: $direct"
echo "$in_full" | grep -q 'Tunnel: full' || fail "the status in full mode"
echo "$to_far" | grep -q "dev $link " || fail "not all IPv4 goes through the tunnel"
echo "$to_router" | grep -q "dev $network " || fail "the router is not direct"
echo "$v6" | grep -q 'No route to host' || fail "IPv6 is not blocked"
echo "$domains" | grep -q '~\.' || fail "no catch-all on $link"
[ "$where" = gateway ] || fail "a name in full mode was asked at: $where"
# Security rule: DNS that would leave by anything but the tunnel is refused.
[ "$direct" = blocked ] || fail "DNS outside the tunnel was not blocked in full mode"
ran "full tunnel"

client status | grep -q 'Tunnel: split' || fail "the status back in split mode"
! ip -4 route get 198.51.100.9 | grep -q "dev $link " || fail "a half is left"
[ -z "$(ip -6 route show table all proto "$PROTOCOL")" ] || fail "IPv6 is still blocked"
! resolvectl domain "$link" | grep -q '~\.' || fail "the catch-all is left"
resolvectl domain "$link" | grep -q 'dept.example.test' || fail "split DNS is gone"
where=$(asked_where after.example)
[ "$where" = network ] || fail "a name back in split mode was asked at: $where"
asked_directly split-direct.example "$router" || fail "DNS outside the tunnel is still blocked in split mode"
ran "back to split tunnel"

# A disconnect in full mode removes the block.
set_tunnel full > full.txt || { cat full.txt; why_not_connected; fail "the switch to full"; }
! asked_directly full-again.example "$router" || fail "DNS outside the tunnel was not blocked again"
# Names systemd-resolved still prefers the runner's own network for: one
# under the domain that network announced, if any, and a single-label one.
# Asked at once, and briefly, since the runner's connections are in the
# tunnel meanwhile.
announced=$(resolvectl domain "$network")
echo "the runner's network: $announced"
suffix=$(echo "$announced" | awk '{ for (i = 4; i <= NF; i++) if ($i !~ /^~/) { print $i; exit } }')
claims=$(resolvectl domain "$link")
echo "the tunnel: $claims"
# The domain it announced is claimed on the tunnel, though the gateway is
# reached by another card (#488). GitHub's runners announce one, so none
# would mean this checks nothing.
[ -n "$suffix" ] || fail "the runner's network announced no domain"
echo "$claims" | grep -qF "~$suffix" || fail "$suffix was not claimed on $link"
local_names=(ubcvpnsingle "announced.$suffix")
queries=()
for name in "${local_names[@]}"; do
    timeout 3 resolvectl query -4 --cache=no "$name" > /dev/null 2>&1 &
    queries+=($!)
done
# Not a bare `wait`: the DNS watchers run in the background too.
wait "${queries[@]}" || true
sleep 1
left=$(grep -E '^(ubcvpnsingle|announced)(\.|$)' "$work/dns-network.txt" || true)
echo "asked about: ${local_names[*]}; left by the runner's network: ${left:-nothing}"
# Security rule: the block refuses them at the runner's network, whichever
# link systemd-resolved chose.
[ -z "$left" ] || fail "a name the local network knows left outside the tunnel: $left"
disconnected() {
    [ "$(client status)" = Disconnected ]
}
client disconnect
within 30 "the disconnect did not end" disconnected
asked_directly disconnected-direct.example "$router" || fail "DNS is still blocked after a disconnect"
ran "full tunnel disconnect"

# Killed in full mode: the tunnel goes, with its halves and DNS, and the
# service systemd starts again removes the rest.
connect || fail "the connect was refused"
wait_connected
client status | grep -q 'Tunnel: full' || fail "the connect was not in full mode"
! asked_directly full-killed.example "$router" || fail "DNS outside the tunnel was not blocked at connect"
[ -n "$(ip -6 route show table all proto "$PROTOCOL")" ] || fail "IPv6 is not blocked"
sudo systemctl reset-failed ubc-vpn.service
before=$(main_pid)
sudo kill -KILL "$before"
started_again() {
    local now
    now=$(main_pid)
    [ "$now" != 0 ] && [ "$now" != "$before" ] && sudo test -S "$SOCKET"
}
within 60 "the killed service was not started again" started_again
[ "$(client status)" = Disconnected ] || fail "status: $(client status)"
[ -z "$(tunnel_links)" ] || fail "a tunnel device is left: $(tunnel_links)"
[ -z "$(our_routes)" ] || fail "routes are left: $(our_routes)"
! resolvectl domain | grep -q '~\.' || fail "a catch-all is left"
asked_directly crashed-direct.example "$router" || fail "DNS is still blocked after the crash"
sudo pkill -f dns_watch.py || true
ran "full tunnel crash"

# --- 8. Uninstalling with --keep-data ---------------------------------------

run_service uninstall --keep-data
[ ! -e "$UNIT" ] && [ ! -e "$WANTS" ] || fail "the unit is left"
nothing_runs || fail "the service still runs"
sudo test -f "$STATE_DIR/state.json" || fail "the state was removed"
[ -f "$POLICY_DIR/policy.json" ] || fail "the policy was removed"
install_service
[ "$(sudo sha256sum "$STATE_DIR/state.json")" = "$state" ] || fail "the owner was lost"
[ "$(client status)" = Disconnected ] || fail "the owner lost it"
ran "uninstall keeps data when asked"

# --- 9. A state folder anyone could have made is emptied --------------------

run_service uninstall
sudo mkdir -m 0777 "$STATE_DIR"
echo '{"owner":"65534"}' | sudo tee "$STATE_DIR/state.json" > /dev/null
sudo chmod 0666 "$STATE_DIR/state.json"
# An update refuses it, and registers nothing.
if install_service 2> refused.txt; then fail "an update took a state folder others can change"; fi
cat refused.txt
[ ! -e "$UNIT" ] || fail "an update that failed registered the service"
install_service --fresh
! sudo test -e "$STATE_DIR/state.json" || fail "the planted state.json is still there"
[ "$(owner_and_mode "$STATE_DIR")" = "0:0 700" ] || fail "the state folder"
[ "$(client status)" = Disconnected ] || fail "status: $(client status)"
[ "$(sudo stat -c '%u %a' "$SOCKET")" = "$(id -u) 600" ] || fail "the planted owner kept it"
ran "planted state emptied"

# --- 10. Uninstalling while connected leaves nothing ------------------------

# In full mode, the setting as saved above, so a connect in it is tried too.
connect || fail "the connect was refused"
wait_connected
client status | grep -q 'Tunnel: full' || fail "not connected in full mode"
stops=$(stopped_lines)
run_service uninstall
nothing_runs || fail "the service still runs"
[ "$(stopped_lines)" -gt "$stops" ] || fail "the service did not stop by itself"
for path in "$UNIT" "$WANTS" "$POLICY_DIR" /run/ubc-vpn; do
    [ ! -e "$path" ] || fail "$path is left"
done
! sudo test -e "$STATE_DIR" || fail "$STATE_DIR is left"
[ "$(systemctl show -p LoadState --value ubc-vpn.service)" = not-found ] || fail "systemd still knows the unit"
[ -z "$(tunnel_links)" ] || fail "a tunnel device is left: $(tunnel_links)"
[ -z "$(our_routes)" ] || fail "routes are left: $(our_routes)"
ran "uninstall leaves nothing"
