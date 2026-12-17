# Wireguard Client
A docker image for a wireguard client with built-in blackholing.
Replacement for my [openvpn-client](https://github.com/valterm/openvpn-client) that works with mullvad.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `WIREGUARD_CONFIG_DIR` | `./configs` | Compose host directory containing WireGuard profiles. |
| `IPV6_ENABLED` | `true` | `false` or `0` disables IPv6, `true` and `1` enable it. |
| `LOCAL_NETWORK` | Empty | Comma-separated RFC 1918 IPv4 or IPv6 ULA addresses or CIDRs, e.g. `192.168.1.12/32,fd00:1::12/128`. |
| `WIREGUARD_HEALTHCHECK_URL` | `https://1.1.1.1/cdn-cgi/trace` | HTTP or HTTPS probe. |