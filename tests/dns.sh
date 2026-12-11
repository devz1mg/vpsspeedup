#!/usr/bin/env bash
set -euo pipefail
[[ ${VPSSPEEDUP_DISPOSABLE:-} == YES && -e /.dockerenv && $(id -u) == 0 && ! -e /var/lib/vpsspeedup/state.json ]] || exit 3
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
p() { python3 vpsspeedup.py "$@"; }
# Give glibc AI_ADDRCONFIG a non-loopback IPv4 address; still no uplink.
ip link add ci0 type veth peer name ci1; ip addr add 192.0.2.20/24 dev ci0
ip link set ci0 up; ip link set ci1 up
mkdir -p /run/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.9\nDomains=~.\nFallbackDNS=\nCacheFromLocalhost=yes\nDNSSEC=no\nDNSOverTLS=no\nCache=no\n' > /run/systemd/resolved.conf.d/70-ci.conf
printf 'nameserver 127.0.0.53\n' > /etc/resolv.conf
python3 tests/dns_fixture.py & fixture=$!; trap 'kill "$fixture" 2>/dev/null || true' EXIT
systemctl restart systemd-resolved
name=lab.vpsspeedup.test
for _ in {1..12}; do if getent ahostsv4 "$name" >/dev/null; then break; fi; sleep .2; done
if ! getent ahostsv4 "$name" >/dev/null; then
  echo 'initial DNS fixture failure'; systemctl is-active systemd-resolved || :
  resolvectl status || :; resolvectl query --type=A "$name" || :; exit 7
fi
resolver=$(sha256sum /etc/resolv.conf); routes=$(resolvectl dns; resolvectl domain)
dns_state() { for v in dns domain default-route dnssec dnsovertls nta; do printf '\n%s\n' "$v"; resolvectl "$v"; done; }
dns_state > /run/ci-policy-before
opts=(--allow-container --no-bbr --no-pmtu --no-tune --restart-dns --dns-probe "$name")
p plan "${opts[@]}" | python3 -c 'import json,sys;a=json.load(sys.stdin);print(a["notes"]);assert a["dns_action"]'
if ! p apply "${opts[@]}"; then
   dns_state > /run/ci-policy-after; diff -u /run/ci-policy-before /run/ci-policy-after || :; exit 8
fi
p apply "${opts[@]}" | python3 -c 'import json,sys;assert json.load(sys.stdin)["result"]=="already-applied"'
getent ahostsv4 "$name" >/dev/null; count=$(wc -c </run/ci-upstream-A)
for _ in {1..5}; do getent ahostsv4 "$name" >/dev/null; done
after=$(wc -c </run/ci-upstream-A); [[ $after == "$count" ]]; echo "PASS: five warm DNS lookups; zero additional A queries to the actual upstream"
p dns-test "$name" --samples 4
p dns-test "$name" --server 127.0.0.9 --samples 2 | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["failed"]==0 and r["servers"]["127.0.0.9"]["p50_ms"] is not None'
p rollback; [[ ! -e /run/systemd/resolved.conf.d/90-vpsspeedup-cache.conf ]]
count=$(wc -c </run/ci-upstream-A); for _ in {1..3}; do getent ahostsv4 "$name" >/dev/null; done
[[ $(wc -c </run/ci-upstream-A) -gt $count ]]; [[ $(sha256sum /etc/resolv.conf) == "$resolver" && $(resolvectl dns; resolvectl domain) == "$routes" ]]
echo 'PASS: cache policy restored, upstream queried again, resolver path and DNS routing unchanged'
