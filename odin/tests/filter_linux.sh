#!/bin/bash
# Tries Ice's service on Linux, as root, in network namespaces of its own, so the computer it runs on notices nothing. For
# ubuntu-24.04 with sudo, and about half a minute.
#
#   odin/tests/filter_linux.sh                   builds what it needs, then asks sudo for root
#   sudo odin/tests/filter_linux.sh ICE CLIENT   with the program and tests/filter_client as they are
#   ONLY=word …                                  only the parts whose name has the word in it
set -u
here=$(dirname "$(realpath "$0")")
if [ $# -lt 2 ]; then
	work=$(mktemp -d /tmp/ice-filter-build.XXXXXX)
	trap 'rm -rf "$work"' EXIT
	odin build "$here/../src" -out:"$work/ice" -debug && odin build "$here/filter_client" -out:"$work/client" -debug || exit 1
	command -v nft > /dev/null || sudo -n test -x /usr/sbin/nft || sudo -n apt-get install -y -q --no-install-recommends nftables > /dev/null
	sudo -n env ONLY="${ONLY:-}" "$0" "$work/ice" "$work/client"
	exit
fi
[ "$(id -u)" = 0 ] || { echo "This needs root."; exit 1; }
ice=$(realpath "$1") client=$(realpath "$2")
# The kernel loads these when they are asked for. Small kernels for the cloud keep some of them in a package of their own.
for module in nfnetlink_queue nfnetlink_log nf_conntrack_netlink inet_diag tcp_diag udp_diag veth nft_queue nft_log nft_ct nft_reject_inet nft_redir; do
	modprobe -q $module || missing="${missing:-} $module"
done
[ -z "${missing:-}" ] || echo "This kernel has no module$missing, or has it built in."
run=$$ # so that two of them can run side by side
a=ice-a-$run b=ice-b-$run
v4=198.51.100.10 v4b=198.51.100.11 names=198.51.100.53 v6=2001:db8:1::10
dir=$(mktemp -d /tmp/ice-filter-XXXXXX)
passed=0 failed=0

finish() {
	jobs -p | xargs -r kill -9 2>/dev/null
	for ns in $a $b; do ip netns pids $ns 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del $ns 2>/dev/null; done
	rm -rf "$dir" "/etc/netns/$a"
}
trap finish EXIT

# ── The world ──
ip netns add $a && ip netns add $b || exit 1
ip link add va-$run netns $a type veth peer name vb-$run netns $b
ip -n $a addr add 198.51.100.2/24 dev va-$run; ip -n $a addr add 2001:db8:1::2/64 dev va-$run nodad
for x in $v4 $v4b $names; do ip -n $b addr add $x/24 dev vb-$run; done; ip -n $b addr add $v6/64 dev vb-$run nodad
for ns in $a $b; do ip -n $ns link set lo up; done
ip -n $a link set va-$run up; ip -n $b link set vb-$run up
mkdir -p "/etc/netns/$a"; echo "nameserver $names" > "/etc/netns/$a/resolv.conf"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=test -addext "subjectAltName=DNS:plain.test,DNS:blocked.test,DNS:second.test,DNS:six.test,DNS:ask.test,DNS:read.test" -keyout "$dir/server.key" -out "$dir/server.pem" 2>/dev/null
ip netns exec $b python3 -I "$here/filter_server.py" "$dir" $v4,$v4b $v6 $names 2> "$dir/server.err" &
# Waits for something to be so, for ten seconds at most.
wait_for() { for _ in $(seq 200); do "$@" 2> /dev/null && return 0; sleep 0.05; done; echo "Waited in vain for: $*"; return 1; }
wait_for grep -q ready "$dir/server.log" || { cat "$dir/server.err"; exit 1; }

inside() { ip netns exec $a "$@"; }
get() { inside curl -sS --cacert "$dir/server.pem" --max-time 12 "$@"; }
start_ice() {
	# Not through `inside`: a function in the background is a shell of its own, and `kill` would only reach that.
	ip netns exec $a env SSL_CERT_FILE="$dir/server.pem" "$ice" service --owner 0 --folder "$dir/keeps" --line "$dir/line" >> "$dir/service.err" 2>&1 &
	service=$!
}
mkfifo "$dir/orders"; touch "$dir/heard"
start_client() { "$client" "$dir/line" 0 < "$dir/orders" >> "$dir/heard" & player=$!; }
tell() { echo "$*" >&3; }
# Waits until the client has heard this, since the last `fresh`.
heard() {
	for _ in $(seq ${2:-100}); do tail -n +$((from + 1)) "$dir/heard" | grep -qE -- "$1" && return 0; sleep 0.05; done
	return 1
}
fresh() { from=$(wc -l < "$dir/heard"); }
# The rules hold when the service says so in its next status, or a moment later when nothing in it has changed.
rules() { fresh; for order in "$@"; do tell "$order"; done; sleep 0.25; fresh; }
part() { [[ $1 == *${ONLY:-}* ]] || return 1; echo "$1"; }
ok() { if "${@:2}"; then passed=$((passed + 1)); echo "  yes  $1"; else failed=$((failed + 1)); echo "  NO   $1"; tail -n +$((from + 1)) "$dir/heard" | tail -8 | sed 's/^/         /'; fi }
not() { ! "$@"; }
now() { date +%s%N; }
took() { echo $((($(now) - $1) / 1000000)); }
quick() { local at; at=$(now); "$@" > /dev/null 2>&1; local code=$?; [ $code -ne 0 ] && [ "$(took $at)" -lt 1500 ]; }

from=0
start_ice; start_client; exec 3> "$dir/orders"
heard "^welcome.*Block" || { echo "The service doesn't answer."; cat "$dir/service.err" "$dir/heard"; exit 1; }

if part "watching"; then
	rules "mode watch"
	ok "a page comes" get -o /dev/null https://plain.test/
	ok "with its program, its name and where it went" heard "^flow .* TCP $v4:443 host=plain.test program=/usr/bin/curl .* on=va-$run"
	ok "and how much moved" heard "(moved|flow) [0-9]+ .*in=[1-9][0-9]{2}"
	ok "the lookup too" heard "^flow .* UDP $names:53 .*curl"
	ok "without a queue" not grep -q "queue flags" <(inside nft list table inet ice_odin)
fi

if part "rules"; then
	cp "$(command -v curl)" "$dir/other"
	rules "mode rules" "rule block name=Site site=blocked.test" "rule block name=Program path=$dir/other" "rule block name=Address address=$v4b" "rule block name=Datagrams address=$v6 port=443"
	ok "what no rule is about goes on" get -o /dev/null https://plain.test/
	ok "a site is blocked, quickly" quick get https://blocked.test/
	ok "and says so" heard "(flow [0-9]+ Blocked|blocked) .*by=Site"
	ok "also when only the greeting has its name" quick get --resolve blocked.test:443:$v4 https://blocked.test/
	ok "the server never heard the name" not grep -q "greeting blocked.test" "$dir/server.log"
	ok "a plain request to it as well" quick get --resolve blocked.test:80:$v4 http://blocked.test/
	ok "which the server never got" not grep -q "request blocked.test" "$dir/server.log"
	ok "a program is blocked, quickly" quick inside "$dir/other" -sS --cacert "$dir/server.pem" --max-time 12 https://plain.test/
	ok "and says so" heard "Blocked .*program=$dir/other .*by=Program"
	ok "an address is blocked, quickly" quick get http://$v4b/
	ok "IPv6 goes on" get -o /dev/null http://[$v6]/
	ok "IPv6 is blocked where a rule says so" quick get https://six.test/
	udp='import socket,sys
s=socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4); s.connect((sys.argv[1],443))
for i in range(5):
    s.send(b"datagram"); s.recv(100)'
	ok "UDP goes on" inside python3 -I -c "$udp" $names
	ok "UDP is refused where a rule says so" quick inside python3 -I -c "$udp" $v6
	heard "Blocked UDP.*by=Datagrams"; sleep 0.3
	ok "and counts as one connection" test "$(tail -n +$((from + 1)) "$dir/heard" | grep -c "Blocked UDP.*by=Datagrams")" = 1
	# The greeting of HTTP/3 for quic.example, sealed by another program (src/hello_test.odin).
	quic=c200000001088394c8f03e51570802616203746f6b4081495a8571d5b4897dd6689f54e95211fa65713eb3f201e07c8cced5c2f176b3c7b2267374565a1df6f6224a9dcbb979261ad7c21e16b077b7e93e7bb0481188a643a3b75e4b80177c4182db8808708cb05599c3d99750ea1ae905cfbafcbe7b62092c7dcc02806b28e9fbb5d8601437c83732d458500a52ca42f116b19d7a052f6d
	http3='import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4); s.connect((sys.argv[1],443)); s.send(bytes.fromhex(sys.argv[2])); s.recv(2000)'
	rules "clear" "rule block name=Other site=other.example"
	ok "HTTP/3 goes on" inside python3 -I -c "$http3" $names $quic
	rules "clear" "http3" "rule block name=Quic site=quic.example"
	ok "HTTP/3 is refused by the name in its greeting" quick inside python3 -I -c "$http3" $names $quic
	ok "and says so" heard "Blocked UDP .*:443 .*by=Quic"
	rules "clear" "unread"
	ok "without the rule it goes on again" get -o /dev/null https://blocked.test/
	ok "UDP as well" inside python3 -I -c "$udp" $v6
fi

if part "a new rule cuts what is open"; then
	rules "mode rules" "clear"
	ip netns exec $a curl -sS -o /dev/null --max-time 12 http://slow.test/slow & slow=$!
	heard "host=slow.test" ; sleep 0.3
	at=$(now); tell "rule block name=Late site=slow.test"; wait $slow
	ok "at once" test "$(took $at)" -lt 1500
	ok "and says so" heard "by=Late"
	sleep 0.2
	ok "the server knows too" not grep -q "ESTAB.*$v4:80" <(ip netns exec $b ss -tn)
	rules "clear"
fi

if part "asking"; then
	rules "mode ask" "answer yes"
	at=$(now)
	ok "yes lets it through" get -o /dev/null https://ask.test/
	ok "the question names the program and the site" heard "^ask [0-9]+ /usr/bin/curl $v4:443 host=ask.test"
	ok "it wasn't held longer than that took" test "$(took $at)" -lt 1500
	fresh; get -o /dev/null https://ask.test/
	ok "and isn't asked again right after" not grep -q "^ask" <(tail -n +$((from + 1)) "$dir/heard")
	rules "answer no"
	ok "no refuses it, quickly" quick get https://second.test/
	ok "and says so" heard "Ask Mode"
	rules "answer never"
	at=$(now); get -o /dev/null http://$v4:80/; code=$?; ms=$(took $at)
	ok "without an answer it goes on after 8 seconds ($ms ms)" test $code = 0 -a $ms -gt 7000 -a $ms -lt 9500
fi

if part "coming in"; then
	rules "mode rules" "clear" "rule block name=Closed address=$v4b direction=in"
	# Without the pipe to the client: while anybody still has it open, the client doesn't notice that it was let go.
	ip netns exec $a python3 -I -m http.server 8000 -d "$dir/keeps" > /dev/null 2>&1 3>&- & web=$!
	listens() { inside ss -tln | grep -q ":8000 "; }
	wait_for listens
	from_b() { ip netns exec $b curl -sS -o /dev/null --max-time 5 --interface "$1" http://198.51.100.2:8000/; }
	ok "is seen, with the program that answers" from_b $v4
	ok "as what it is" heard "TCP $v4:[0-9]+ .*program=/usr/bin/python3.* inbound"
	ok "and is refused where a rule says so" quick from_b $v4b
	ok "which is only about that direction" get -o /dev/null http://$v4b/
	kill $web; wait $web 2> /dev/null
	rules "clear"
fi

if part "speed"; then
	# The best of three, in megabytes a second: something else may be running here.
	speed() { for _ in 1 2 3; do get -o /dev/null -w '%{speed_download}\n' http://plain.test/big; done | sort -n | tail -1 | awk '{ printf "%d", $1 / 1000000 }'; }
	many() { inside python3 -I - $v4 <<-'PY'
		import concurrent.futures, http.client, sys, time
		at = time.time()
		def one(_):
		    c = http.client.HTTPConnection(sys.argv[1], 80, timeout=10); c.request("GET", "/"); n = c.getresponse().read(); c.close(); return len(n) > 0
		with concurrent.futures.ThreadPoolExecutor(32) as pool: good = sum(pool.map(one, range(1000)))
		print(good, int((time.time() - at) * 1000))
		PY
	}
	# All thousand arrived, and at least so many of them with a program.
	all_seen() {
		local all known
		for _ in $(seq 100); do
			all=$(tail -n +$((from + 1)) "$dir/heard" | grep "^flow .* TCP $v4:80 ") known=$(grep -c python3 <<< "$all") all=$(wc -l <<< "$all")
			[ "$all" = 1000 ] && [ "$known" -ge "$1" ] && return 0
			sleep 0.05
		done
		echo "       $all seen, $known with a program"; return 1
	}
	rules "mode rules" "clear" "rule block site=nobody.test"
	with=$(speed); fresh
	read -r good with_ms < <(many)
	ok "1,000 quick connections all work" test "$good" = 1000
	ok "and all are seen, each with its program" all_seen 1000
	rules "mode watch"; watching=$(speed); fresh; read -r good watching_ms < <(many)
	ok "1,000 while it only watches" test "$good" = 1000
	# Watching holds nothing back, so a connection can be over before its program is looked up. That must stay rare.
	ok "and all are seen, nearly all with their program" all_seen 900
fi

if part "nobody is there"; then
	rules "mode ask" "clear" "answer never" "unread"
	exec 3>&-; wait $player # the window closes
	at=$(now)
	ok "nobody is asked" get -o /dev/null https://plain.test/while-away
	ok "so nothing waits" test "$(took $at)" -lt 1500
	sleep 0.5; kill $service; wait $service; start_ice # it also survives a restart
	fresh; start_client; exec 3> "$dir/orders"
	ok "the next window hears of it" heard "^flow .* TCP $v4:443 host=plain.test program=/usr/bin/curl" 400
	sleep 0.5; fresh; tell drop
	heard "^welcome" 200; sleep 1
	ok "and only once" not grep -q "^flow .*host=plain.test" <(tail -n +$((from + 1)) "$dir/heard")
fi

if part "reading along"; then
	fresh; tell "authority $dir/ice.der"; tell "read site=read.test,six.test"; tell "mode watch"; tell "clear"
	heard "reading=true"
	openssl x509 -inform der -in "$dir/ice.der" -out "$dir/ice.pem"
	read_get() { inside curl -sS --max-time 12 --cacert "$dir/ice.pem" "$@"; }
	ok "a page comes, with Ice's certificate" grep -q "hello from read.test" <(read_get https://read.test/one)
	ok "and Ice has read it" heard "^read .* GET .*read.test/one status=200 decrypted=true"
	ok "over IPv6 as well" grep -q "hello from six.test" <(read_get https://six.test/two)
	ok "which it has read, too" heard "^read .* GET .*six.test/two status=200"
	ok "each is one connection" test "$(tail -n +$((from + 1)) "$dir/heard" | grep -c "^flow .* TCP .*:443 .*host=read.test")" = 1
	ok "other sites keep their own certificate" get -o /dev/null https://plain.test/
	rules "mode rules" "rule block name=Site site=read.test"
	ok "a rule still counts" quick read_get https://read.test/three
	rules "clear" "unread"
	ok "and afterwards nobody reads" get -o /dev/null https://read.test/
fi

if part "another firewall"; then
	rules "mode rules" "clear" "rule block name=Site site=blocked.test"
	inside nft flush ruleset
	inside nft -f - <<-'NFT'
		table inet other { chain out { type filter hook output priority 0; policy accept; tcp dport 81 counter reject; }; }
	NFT
	sleep 1.6
	ok "Ice's table comes back after somebody took everything away" quick get https://blocked.test/
	ok "and the other one stays as it is" grep -q "dport 81" <(inside nft list ruleset)
fi

if part "a service that dies"; then
	rules "mode rules" "clear" "rule block name=Site site=blocked.test"
	ip netns exec $a curl -sS -o "$dir/slow" --max-time 6 http://plain.test/slow 2> /dev/null & slow=$!
	sleep 0.5; kill -9 $service; wait $service 2> /dev/null
	before=$(stat -c %s "$dir/slow"); at=$(now)
	ok "takes nothing along: new connections open" get -o /dev/null https://plain.test/
	ok "at once" test "$(took $at)" -lt 1000
	sleep 0.6
	ok "and what was open goes on" test "$(stat -c %s "$dir/slow")" -gt "$before"
	kill $slow 2> /dev/null; wait $slow 2> /dev/null
	fresh; start_ice
	ok "the next one is found again" heard "^welcome.*Block" 400
	ok "and remembers the rules" quick get https://blocked.test/
	kill -9 $service; wait $service 2> /dev/null
	inside "$ice" service --clean
	ok "cleaning up leaves nothing" not grep -q ice_odin <(inside nft list ruleset)
	start_ice; fresh; heard "^welcome.*Block" 400
fi

if part "the line"; then
	ok "belongs to its owner" test "$(stat -c '%a %u' "$dir/line")" = "600 0"
	ok "nobody else gets through it" not timeout 2 setpriv --reuid 65534 --clear-groups python3 -I -c "import socket; socket.socket(socket.AF_UNIX).connect('$dir/line')" 2> /dev/null
	ok "its folder is closed" test "$(stat -c %a "$dir/keeps")" = 700
fi

if part "stopping"; then
	rules "mode rules" "clear" "rule block name=Site site=blocked.test"
	at=$(now); kill $service; wait $service; code=$?
	ok "takes a moment and goes well" test $code = 0 -a "$(took $at)" -lt 2000
	ok "nothing of it is left" not grep -q ice_odin <(inside nft list ruleset)
	ok "nor its socket" not test -e "$dir/line"
	ok "and everything goes through" get -o /dev/null https://blocked.test/
	if part "speed"; then
		without=$(speed); read -r good without_ms < <(many)
		echo "  A download: $without MB/s without Ice, $watching while it watches, $with with rules."
		echo "  1,000 connections: $without_ms ms without Ice, $watching_ms while it watches, $with_ms with rules."
	fi
fi

grep -v "^$" "$dir/service.err" | tail -5
echo "$passed good, $failed not"
[ $failed = 0 ]
