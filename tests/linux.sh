#!/usr/bin/env bash
# Destructive fixture in an ephemeral hosted runner only. Not an install script.
set -euo pipefail
[[ ${VPSSPEEDUP_DISPOSABLE:-} == YES && $(id -u) == 0 && ! -e /var/lib/vpsspeedup/state.json && ! -e /etc/sysctl.d/90-vpsspeedup.conf ]] || exit 3
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
p() { python3 vpsspeedup.py "$@"; }
t=$(mktemp -d /root/vpsspeedup-ci.XXXXXX);pid='';cc=$(sysctl -n net.ipv4.tcp_congestion_control);mt=$(sysctl -n net.ipv4.tcp_mtu_probing);fo=$(sysctl -n net.ipv4.tcp_fastopen)
original_allowed=$(sysctl -n net.ipv4.tcp_allowed_congestion_control)
web=$(mktemp -d /var/tmp/vpsspeedup-static.XXXXXX); chmod 0755 "$web"
cleanup() {
  set +e; if [[ -n $pid ]]; then kill "$pid"; wait "$pid"; fi
  for n in client router server; do ip netns del "vs-ci-$n" >/dev/null 2>&1; done
  if [[ -f /var/lib/vpsspeedup/state.json ]]; then p rollback; fi
  sysctl -q -w net.ipv4.tcp_congestion_control="$cc" net.ipv4.tcp_mtu_probing="$mt" net.ipv4.tcp_fastopen="$fo" net.ipv4.tcp_allowed_congestion_control="$original_allowed"; rm -rf -- "$t" "$web"
}
trap cleanup EXIT
inventory() { python3 -c 'import vpsspeedup as v,json;print(json.dumps(v.net_inventory(),sort_keys=True))'; }
inv=$(inventory);dns=$(sha256sum /etc/resolv.conf)
sysctl -q -w net.ipv4.tcp_congestion_control=cubic net.ipv4.tcp_mtu_probing=0 net.ipv4.tcp_fastopen=1 net.ipv4.tcp_allowed_congestion_control='reno cubic'
allowed_before=$(sysctl -n net.ipv4.tcp_allowed_congestion_control | tr " " "\n" | sort -u)
p plan --no-dns --tfo --persist; p apply --no-dns --tfo --persist
python3 -c 'import socket; s=socket.socket(); cc=s.getsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,32).split(b"\0")[0];print("new socket TCP_CONGESTION:",cc.decode());assert cc==b"bbr"'
[[ $(sysctl -n net.ipv4.tcp_mtu_probing) == 1 && $(sysctl -n net.ipv4.tcp_fastopen) == 3 && -f /etc/sysctl.d/90-vpsspeedup.conf ]]
[[ $(sysctl -n net.ipv4.tcp_slow_start_after_idle) == 0 && $(sysctl -n net.ipv4.tcp_notsent_lowat) -le 131072 ]]
p apply --no-dns --tfo --persist | python3 -c 'import json,sys;assert json.load(sys.stdin)["result"]=="already-applied"'
sysctl -q -w net.ipv4.tcp_mtu_probing=2; if p rollback; then exit 4; fi
[[ $(sysctl -n net.ipv4.tcp_mtu_probing) == 2 ]]; sysctl -q -w net.ipv4.tcp_mtu_probing=1; p rollback
[[ $(sysctl -n net.ipv4.tcp_congestion_control) == cubic && $(sysctl -n net.ipv4.tcp_mtu_probing) == 0 && $(sysctl -n net.ipv4.tcp_fastopen) == 1 && ! -e /etc/sysctl.d/90-vpsspeedup.conf ]]
[[ $(sysctl -n net.ipv4.tcp_allowed_congestion_control | tr " " "\n" | sort -u) == "$allowed_before" ]]
[[ $(inventory) == "$inv" && $(sha256sum /etc/resolv.conf) == "$dns" ]]; echo 'PASS: BBR on a new actual TCP socket, PMTU, TFO, persistence, drift refusal, exact rollback'
# Only the test namespaces receive these links, queues and routes. No host route changes.
for n in client router server; do ip netns add "vs-ci-$n"; ip -n "vs-ci-$n" link set lo up; done
ip link add c0 netns vs-ci-client type veth peer name r0 netns vs-ci-router
ip link add r1 netns vs-ci-router type veth peer name s0 netns vs-ci-server
for e in 'client c0 192.0.2.1/30 1500' 'router r0 192.0.2.2/30 1500' 'router r1 198.51.100.1/30 1400' 'server s0 198.51.100.2/30 1400'; do
  read -r ns dev ip4 mtu <<<"$e";ip -n "vs-ci-$ns" addr add "$ip4" dev "$dev";ip -n "vs-ci-$ns" link set "$dev" mtu "$mtu" up
done
ip -n vs-ci-client route add default via 192.0.2.2;ip -n vs-ci-server route add default via 198.51.100.1
ip netns exec vs-ci-router sysctl -q -w net.ipv4.ip_forward=1
ip netns exec vs-ci-client tc qdisc add dev c0 root netem delay 12ms;ip netns exec vs-ci-server tc qdisc add dev s0 root netem delay 12ms
c() { ip netns exec vs-ci-client python3 vpsspeedup.py "$@"; }
c mtu 198.51.100.2 | tee "$t/mtu.json"
python3 - "$t/mtu.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));assert x['largest_confirmed_ip_bytes']==1400 and x['link_mtu']==1500 and x['probes']<=16
PY
echo 'PASS: routed 1400-byte bottleneck found behind 1500-byte client link'
# Apply PMTU guardrails on IPv6 too: actual IPv6 echo, no new interface configuration outside the fixture.
c mtu ::1 --ceiling 1280 | python3 -c 'import json,sys;v=json.load(sys.stdin);assert v["ip_family"]==6 and v["largest_confirmed_ip_bytes"]==1280'
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=bench.vpsspeedup.test' -addext 'subjectAltName=DNS:bench.vpsspeedup.test' -keyout "$t/key" -out "$t/cert" 2>/dev/null
mkdir "$t/logs"
dd if=/dev/urandom of="$web/sample.bin" bs=1M count=4 status=none; chmod 0644 "$web/sample.bin"
cat >"$t/nginx.conf" <<EOF
worker_processes 1; daemon off; master_process off; pid $t/pid; error_log $t/logs/error.log;
events { worker_connections 128; }
http { access_log off; ssl_protocols TLSv1.2 TLSv1.3; ssl_certificate $t/cert; ssl_certificate_key $t/key;
server { listen 198.51.100.2:8443 ssl; keepalive_timeout 0; return 200 'ok'; }
server { listen 198.51.100.2:8444 ssl; include $PWD/examples/nginx-reuse.conf;
location = / { return 200 'ok'; } location = /sample.bin { alias $web/sample.bin; gzip off; limit_rate 1m; } }
}
EOF
ip netns exec vs-ci-server nginx -t -p "$t/" -c "$t/nginx.conf";ip netns exec vs-ci-server nginx -p "$t/" -c "$t/nginx.conf" & pid=$!
for _ in {1..20}; do if ip netns exec vs-ci-server ss -H -ltn 'sport = :8444' | grep -q .; then break; fi;sleep .1;done
for port in 8443 8444; do c measure "https://bench.vpsspeedup.test:$port/" --resolve-ip 198.51.100.2 --ca "$t/cert" --pairs 5 >"$t/$port.json"; done
python3 - "$t" <<'PY'
import json,sys,pathlib
root=pathlib.Path(sys.argv[1]);old,new=(json.loads((root/f'{p}.json').read_text()) for p in (8443,8444));assert old['failed_pairs']==new['failed_pairs']==0 and old['repeat_reconnected']==5 and new['repeat_reused']==5
print('PASS: HTTPS A/B, 5 sequential pairs each; new connections %d -> %d, repeat TTFB p50 %.3f -> %.3f ms (two private 12 ms netem links)' % (old['new_requests']['count'],new['new_requests']['count'],old['repeat_ttfb_ms']['p50'],new['repeat_ttfb_ms']['p50']))
PY
if c measure 'https://bench.vpsspeedup.test:8444/' --resolve-ip 198.51.100.2 --pairs 1 >"$t/untrusted.json"; then exit 5; fi
python3 - "$t/untrusted.json" <<'PY'
import sys,json
r=json.load(open(sys.argv[1]));assert r['failed_pairs']==1 and r['successful_pairs']==0
PY
# Observe the sending kernel socket while the client measures a real constrained transfer.
args=(client https://bench.vpsspeedup.test:8444/ --family 4 --samples 6 --interval .15 --mib 4 --file /sample.bin --resolve-ip 198.51.100.2 --ca "$t/cert")
c "${args[@]}" --save "$t/a.json" > /dev/null & probe_pid=$!
ip netns exec vs-ci-server python3 vpsspeedup.py observe --port 8444 --peer 192.0.2.1 --seconds 7 > "$t/socket.json"
wait "$probe_pid"; c "${args[@]}" --save "$t/b.json" >/dev/null
p compare "$t/a.json" "$t/b.json" > "$t/ab.json"
python3 - "$t" <<'PY'
import json,sys,pathlib
root=pathlib.Path(sys.argv[1]);a,s,ab=(json.loads((root/f'{n}.json').read_text()) for n in ('a','socket','ab'))
r=a['paths']['4']; assert r['idle']['tcp_connect_ms']['p50']>0 and r['download']['bytes']==4194304 and r['loaded']['successful']>=3 and r['delta_p95_ms'] is not None
assert s['status']=='observed' and s['sender_rtt_ms']['p50']>0 and s['congestion_algorithms'] and s['acked_bytes_observed']>65536,s
assert ab['paths']['4']['status']=='comparable' and ab['paths']['4']['download_mbps']['delta_after_minus_before'] is not None
print('PASS: routed client GET, bounded bytes, idle/loaded TCP, sender TCP_INFO and paired A/B; idle p95=%.2f ms, loaded p95=%.2f ms, %.2f Mbit/s (limited fixture), sending algorithm(s)=%s' % (r['idle']['tcp_connect_ms']['p95'],r['loaded']['tcp_connect_ms']['p95'],r['download']['end_to_end_mbps'],','.join(s['congestion_algorithms'])))
PY
