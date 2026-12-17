# Wireguard Client
A docker image for a wireguard client with built-in blackholing.
Replacement for my [openvpn-client](https://github.com/valterm/openvpn-client) that works with mullvad.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `IPV6_ENABLED` | `true` | Set to `false` or `0` to block IPv6 and use only the IPv4 addresses, routes, and DNS servers in the selected config. Set to `true` or `1` to allow IPv6 through a WireGuard config that supports it. |
| `LOCAL_NETWORK` | Empty | Comma-separated IPv4 or IPv6 source CIDRs allowed to open inbound connections on Docker's bridge interface.|
| `WIREGUARD_HEALTHCHECK_URL` | `https://1.1.1.1/cdn-cgi/trace` | HTTP or HTTPS endpoint the Docker health check requests through `wg0` every 30 seconds. |
