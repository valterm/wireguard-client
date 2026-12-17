FROM alpine:3.25

RUN apk add --no-cache \
    bash \
    curl \
    dnscrypt-proxy \
    nftables \
    setpriv \
    tini \
    wireguard-tools-wg-quick \
    && mkdir -p /etc/wireguard \
    && chmod 0700 /etc/wireguard

# Quad9 for DoH
COPY <<'TOML' /etc/dnscrypt-proxy.toml
listen_addresses = ['127.0.0.1:53']
server_names = ['quad9-primary', 'quad9-secondary']
dnscrypt_servers = false
doh_servers = true
ignore_system_dns = true
bootstrap_resolvers = []
netprobe_timeout = 0
cache = false

[static.quad9-primary]
# 9.9.9.9
stamp = 'sdns://AgMAAAAAAAAABzkuOS45LjkADWRucy5xdWFkOS5uZXQKL2Rucy1xdWVyeQ'
[static.quad9-secondary]
# 149.112.112.112
stamp = 'sdns://AgMAAAAAAAAADzE0OS4xMTIuMTEyLjExMgANZG5zLnF1YWQ5Lm5ldAovZG5zLXF1ZXJ5'
TOML

COPY --chmod=755 entrypoint.sh /usr/local/bin/

ENV IPV6_ENABLED=true

# Healthcheck
ENV WIREGUARD_HEALTHCHECK_URL=https://1.1.1.1/cdn-cgi/trace
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s --retries=1 \
    CMD test -f /run/wireguard.ready && test -e /sys/class/net/wg0 && \
        exec setpriv --no-new-privs --bounding-set=-all --reuid=65534 --regid=65534 --clear-groups -- \
        sh -ec 'nslookup -type=A example.org >/dev/null && \
        exec curl -q --fail --silent --show-error --output /dev/null \
        --interface "if!wg0" --noproxy "*" --proto "=http,https" \
        --max-time 5 -- "$WIREGUARD_HEALTHCHECK_URL"'

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
