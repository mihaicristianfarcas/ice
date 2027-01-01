#!/bin/bash
# Reads along with real programs: curl and openssl as apps and servers, OpenSSL's and NSS's own look at the certificates, and
# the list of trusted certificates of this Linux. For ubuntu-24.04 with sudo, and about half a minute.
#
#   odin/tests/reading_linux.sh
#
# Everything happens on copies: its own network without a way out, its own /etc/hosts, its own certificates. When it ends, the
# computer is as it was.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=${ICE_READING_WORK:-}

if [ -z "$work" ]; then
	work=$(mktemp -d /tmp/ice-reading.XXXXXX)
	trap 'sudo rm -rf "$work"' EXIT
	if ! command -v certutil >/dev/null; then sudo apt-get install -y -q --no-install-recommends libnss3-tools >/dev/null; fi
	odin build "$here/src" -build-mode:test -out:"$work/ice-tests" -debug -define:ODIN_TEST_NAMES=ice.the_script_for_linux_gets_what_it_asks_for
	sudo unshare --mount --net --pid --fork --mount-proc env ICE_READING_WORK="$work" HOME="$work/home" "$0"
	exit
fi

ip link set lo up
cd "$work"
mkdir -p home/.pki/nssdb ssl shared
cp -a /etc/ssl/. ssl/ && mount --bind ssl /etc/ssl
mount --bind shared /usr/local/share/ca-certificates
printf '127.0.0.1 localhost shop.example wrong.example other.example\n' > hosts && mount --bind hosts /etc/hosts

fail() { echo "NOT AS PROMISED: $*" >&2; [ -e events ] && tail -20 events >&2; exit 1; }
fine() { echo "ok  $*"; }

# ── Servers, with certificates of a company that this computer trusts ──
{
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -subj "/CN=A Company" -days 3 -addext basicConstraints=critical,CA:TRUE
	for name in shop.example client.example; do
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $name.key -out $name.csr -subj "/CN=$name"
		openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -out $name.pem -days 2 -extfile <(echo "subjectAltName=DNS:$name")
	done
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout self.key -out self.pem -subj "/CN=shop.example" -days 3 -addext subjectAltName=DNS:shop.example
} 2>/dev/null
cp ca.pem /usr/local/share/ca-certificates/a-company.crt && update-ca-certificates >/dev/null 2>&1
certutil -N -d sql:home/.pki/nssdb --empty-password

mkdir www && head -c 60000000 /dev/urandom > www/large && echo "two apples" > www/small
serve() { (cd www && exec openssl s_server -quiet -WWW -accept "$1" "${@:2}" >/dev/null 2>&1) & }
serve 7443 -cert ../shop.example.pem -key ../shop.example.key
serve 7444 -cert ../shop.example.pem -key ../shop.example.key -tls1_2
serve 7445 -cert ../self.pem -key ../self.key
serve 7446 -cert ../shop.example.pem -key ../shop.example.key -Verify 1 -verify_return_error -CAfile ../ca.pem
(cd www && exec python3 -m http.server --bind 127.0.0.1 7080 >/dev/null 2>&1) &

# ── Ice ──
mkfifo wishes answers
ICE_READING_SCRIPT=$work ./ice-tests < wishes > log 2>&1 & ice=$!
exec 3> wishes 4< answers
touch events
# Reads on until a line begins like this. What Ice tells about connections is on the way, and is kept.
until_says() { local line; while IFS= read -r -t 20 line <&4; do echo "$line" >> events; case $line in "$1"*) echo "$line"; return;; esac; done; fail "Ice didn’t say “$1”"; }
ask() { echo "$1" >&3; until_says "$1"; }
port=$(until_says port); port=${port#port }
get() { curl -q -sS --max-time 20 --noproxy '' --proxy "http://127.0.0.1:$port" "$@"; }

for p in 7443 7444 7445 7446 7080; do
	for _ in $(seq 100); do (exec 5<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.05; done
done

# ── What OpenSSL thinks of the certificates ──
ask certificate >/dev/null
openssl verify -x509_strict -purpose sslserver -verify_hostname shop.example -CAfile ice.pem leaf.pem >/dev/null || fail "OpenSSL doesn’t accept the certificate"
! openssl verify -purpose sslserver -verify_hostname wrong.example -CAfile ice.pem leaf.pem >/dev/null 2>&1 || fail "it is good for another name"
! openssl verify -purpose smimesign -CAfile ice.pem leaf.pem >/dev/null 2>&1 || fail "it is good for mail"
[ "$(stat -c %a authority)" = 600 ] || fail "others can read the key"
fine "OpenSSL accepts the certificates, for this name and for websites only"

# ── An app that doesn't trust Ice ──
[ "$(ask trusted)" = "trusted false" ] || fail "trusted before anybody agreed"
get https://shop.example:7443/small > out 2>&1 && fail "curl accepted a stranger’s certificate"
until_says "unread The app didn’t accept" >/dev/null
[ "$(get https://shop.example:7443/small)" = "two apples" ] || fail "the second try should pass untouched"
until_says "unread This app doesn’t accept" >/dev/null
fine "an app that doesn’t accept Ice is left alone after the first time"

# ── Trusted by the system ──
[ "$(ask trust)" = "trust ." ] || fail "the system didn’t take the certificate"
[ "$(ask trusted)" = "trusted true" ] || fail "the system doesn’t know the certificate"
certutil -L -d sql:home/.pki/nssdb | grep -q "Ice Local Inspection CA *C,," || fail "NSS doesn’t have it for websites only"
fine "the system and the browsers trust it"

finish() {
	exec 3>&-
	# It still says which connections it closes. Somebody has to listen until the end, or saying it would kill it.
	cat <&4 >> events
	exec 4<&-
	wait $ice || { cat log >&2; fail "Ice’s own checks"; }
}
# Ice remembers for ten minutes that curl didn’t want to be read. As after a restart, it starts over, with the key it kept.
restart() {
	finish
	ICE_READING_SCRIPT=$work ./ice-tests < wishes > log 2>&1 & ice=$!
	exec 3> wishes 4< answers
	port=$(until_says port); port=${port#port }
}
restart

# ── Read along ──
for p in 7443 7444; do
	[ "$(get https://shop.example:$p/small)" = "two apples" ] || fail "curl got something else from $p"
	until_says read >/dev/null
	until_says closed >/dev/null
done
shown=$(openssl s_client -proxy "127.0.0.1:$port" -connect shop.example:7443 -servername shop.example -verify_return_error -verify_hostname shop.example </dev/null 2>/dev/null) || fail "openssl doesn’t accept the connection"
grep -q "issuer=.*Ice Local Inspection CA" <<< "$shown" || fail "openssl wasn’t shown Ice’s certificate"
fine "curl and openssl are read, with TLS 1.3 and 1.2"

want=$(sha256sum < www/large)
for _ in 1 2 3 4; do (get https://shop.example:7443/large | sha256sum > large.$BASHPID) & loads+=($!); done
wait "${loads[@]}"
for sum in large.*; do [ "$(cat "$sum")" = "$want" ] || fail "a large file arrived changed"; done
fine "four times 60 MB arrive as they were sent"

[ "$(get http://shop.example:7080/small)" = "two apples" ] || fail "without encryption"
get https://other.example:7443/small > out 2>&1 && fail "a certificate for another name was accepted"
fine "plain requests and names that aren’t read pass"

# ── Servers ──
if get https://shop.example:7445/small > out 2>&1; then fail "a server that anybody could be was believed"; fi
until_says "unread The server couldn’t prove that it is shop.example" >/dev/null
fine "a server that can’t prove who it is gets nothing"
[ "$(get --cert client.example.pem --key client.example.key https://shop.example:7446/small)" = "two apples" ] || fail "the app’s own certificate didn’t reach the server"
until_says "unread The server asks for a certificate" >/dev/null
fine "a server that asks who the app is hears it from the app"

# ── And back ──
restart
[ "$(ask untrust)" = "untrust ." ] || fail "the system kept the certificate"
[ "$(ask trusted)" = "trusted false" ] || fail "the system still trusts it"
! certutil -L -d sql:home/.pki/nssdb | grep -q Ice || fail "NSS still has it"
get https://shop.example:7443/small > out 2>&1 && fail "curl still trusts Ice"
echo forget >&3 && until_says forgotten >/dev/null
[ ! -e authority ] || fail "the key is still there"
finish
[ -z "$(ls shared | grep -v a-company)" ] || fail "something was left behind"
fine "nothing of Ice is left"
