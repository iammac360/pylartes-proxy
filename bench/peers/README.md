# Peer qualification

These are **unqualified** forwarding fixtures. Run each alone inside a disposable, loopback-only network namespace. Map origin.test to 127.0.0.1 in its private hosts file. Bind the same synthetic HTTP and HTTPS origins to 18080 and 18443 there. Generate a temporary 64-character hex bearer value and set the corresponding SHA-256 digest on the Pylartes lab route. Never substitute production credentials. From this directory, use a private working directory for rendered inputs.

```sh
umask 077
out=$(mktemp -d)
export LAB_TOKEN=$(openssl rand -hex 32)
sed "s/@TOKEN@/$LAB_TOKEN/g" squid.conf.in > "$out/squid.conf"
sed "s/@TOKEN@/$LAB_TOKEN/g" envoy.yaml.in > "$out/envoy.yaml"
squid -k parse -f "$out/squid.conf"
envoy --mode validate -c "$out/envoy.yaml"
# Start exactly one at a time
squid -N -f "$out/squid.conf"
envoy -c "$out/envoy.yaml"
mitmdump -q --mode regular --listen-host 127.0.0.1 --listen-port 18083 \
  --set connection_strategy=lazy --set http2=false --ignore-hosts '^origin[.]test:18443$' -s mitm.py
```

The [Squid ACL](https://www.squid-cache.org/Doc/config/http_access/) and [Envoy CONNECT route](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/http/upgrades) target fixed local ports. The [mitmproxy ignore rule](https://docs.mitmproxy.org/stable/howto/ignore-domains/) is intended for opaque TLS. Verify hook ordering, treatment of Proxy-Authorization, DNS, port matching and certificate identity on each installed version. Any missing, duplicate or incorrect credential, wrong method, destination or port must deny before contacting the origin. Assert proxy credentials never arrive at either server. Use the same valid GET, content, status, connection count, warmups and paired direct reference. Reject mismatched caching, compression, connection reuse, retries, TLS trust or CPU sets. Measure request processing separately from setup. These simple guards do not replicate tenant lookup or all framing rules. Report only the qualified common subset.

| Workload | Qualification status |
|---|---|
| HTTP and opaque CONNECT | Templates only. Require the positive and negative preflight above, including a verified client TLS handshake through CONNECT |
| Inspected TLS | Separate cohort requiring identical leaf, upstream roots, protocol and verification. None qualified. Default mitmproxy interception would invalidate the opaque comparison |
| YARA and AV | No equivalent hold-before-release adapters or version fencing for these peers. Exclude those rows |
