FROM alpine:3.25

RUN apk add --no-cache \
    bash \
    curl \
    nftables \
    openresolv \
    setpriv \
    tini \
    wireguard-tools-wg-quick

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY configure-inbound.sh /usr/local/bin/configure-inbound.sh

ENV IPV6_ENABLED=true

# A successful request verifies that the peer is carrying traffic now.
ENV WIREGUARD_HEALTHCHECK_URL=https://1.1.1.1/cdn-cgi/trace
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s --retries=1 \
    CMD curl -q --fail --silent --show-error --output /dev/null \
        --interface 'if!wg0' --noproxy '*' --proto '=http,https' \
        --max-time 5 -- "$WIREGUARD_HEALTHCHECK_URL"

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
