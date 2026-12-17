#!/usr/bin/env bash
set -euo pipefail

# Install both address families' drop policies before reading any config.
nft -f - <<'NFT'
add table inet wireguard_killswitch
flush table inet wireguard_killswitch
table inet wireguard_killswitch {
    chain input { type filter hook input priority filter; policy drop; }
    chain output { type filter hook output priority filter; policy drop; }
    chain forward { type filter hook forward priority filter; policy drop; }
}
NFT

case "${IPV6_ENABLED-true}" in
    true|1) ipv6_enabled=true ;;
    false|0) ipv6_enabled=false ;;
    *)
        printf 'IPV6_ENABLED must be true, false, 1, or 0\n' >&2
        exit 1
        ;;
esac

if [[ $ipv6_enabled == false ]]; then
    # Keep IPv6 blocked even when later rules allow tunnel and transport traffic.
    nft -f - <<'NFT'
add rule inet wireguard_killswitch input meta nfproto ipv6 drop
add rule inet wireguard_killswitch output meta nfproto ipv6 drop
NFT
fi

shopt -s nullglob dotglob
configs=()
for candidate in /configs/*.conf; do
    if [[ -f $candidate && -r $candidate ]]; then
        configs+=("$candidate")
    fi
done
if ((${#configs[@]} == 0)); then
    printf 'No readable WireGuard .conf files in /configs\n' >&2
    exit 1
fi

config_index=$(shuf -i "0-$((${#configs[@]} - 1))" -n 1)
selected_config=${configs[config_index]}

# wg-quick derives the interface name from the config's basename.
umask 077
config_dir=$(mktemp -d)
config="$config_dir/wg0.conf"
trap 'rm -f -- "$config"; rmdir -- "$config_dir"' EXIT
if [[ $ipv6_enabled == true ]]; then
    cat -- "$selected_config" > "$config"
else
    # Remove IPv6 addresses, routes, and DNS servers from the temporary copy.
    awk '
        {
            line = $0
            sub(/#.*/, "", line)
            if (tolower(line) ~ /^[[:space:]]*(address|allowedips|dns)[[:space:]]*=/) {
                equals = index(line, "=")
                count = split(substr(line, equals + 1), values, /[,[:space:]]+/)
                separator = " "
                filtered = ""
                for (i = 1; i <= count; i++) {
                    if (values[i] != "" && values[i] !~ /:/) {
                        filtered = filtered separator values[i]
                        separator = ", "
                    }
                }
                if (filtered != "") print substr(line, 1, equals) filtered
            } else {
                print
            }
        }
    ' < "$selected_config" > "$config"
fi

if grep -Eiq '^[[:space:]]*(PreUp|PostUp|PreDown|PostDown)[[:space:]]*=' "$config"; then
    printf 'WireGuard configs with shell hooks are unsupported: %s\n' "$selected_config" >&2
    exit 1
fi

# Let openresolv take ownership of Docker's resolv.conf for configs with DNS.
if grep -Eiq '^[[:space:]]*DNS[[:space:]]*=' "$config"; then
    resolvconf -u
fi

printf 'Loading WireGuard config %s\n' "$selected_config" >&2
if ! WG_ENDPOINT_RESOLUTION_RETRIES=0 wg-quick up "$config"; then
    printf 'WireGuard setup failed. Use an endpoint IP if the hostname needs DNS.\n' >&2
    exit 1
fi

# wg-quick sets the mark for default routes. Split-tunnel configs may lack one.
fwmark=$(wg show wg0 fwmark)
if [[ $fwmark == off ]]; then
    wg set wg0 fwmark 51820
    fwmark=$(wg show wg0 fwmark)
fi
listen_port=$(wg show wg0 listen-port)

# Allow tunnel traffic, its encrypted UDP transport, and IPv6 neighbor discovery.
nft -f - <<NFT
add rule inet wireguard_killswitch input iifname "wg0" accept
add rule inet wireguard_killswitch input ct mark $fwmark ct state { established, related } accept
add rule inet wireguard_killswitch input ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
add rule inet wireguard_killswitch output oifname "wg0" accept
add rule inet wireguard_killswitch output udp sport $listen_port meta mark $fwmark ct mark set meta mark accept
add rule inet wireguard_killswitch output ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
NFT

if [[ -n ${LOCAL_NETWORK-} ]]; then
    bash /usr/local/bin/configure-inbound.sh "$fwmark" "$ipv6_enabled"
fi

rm -f -- "$config"
rmdir -- "$config_dir"
trap - EXIT
umask 022

exec setpriv --no-new-privs --bounding-set=-net_admin,-net_raw -- "$@"
