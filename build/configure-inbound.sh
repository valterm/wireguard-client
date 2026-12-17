#!/usr/bin/env bash
set -euo pipefail

wg_mark=$1
ipv6_enabled=$2

ipv4_sources=
ipv6_sources=
IFS=, read -ra entries <<< "$LOCAL_NETWORK"
for source in "${entries[@]}"; do
    if [[ $source =~ ^[0-9.]+(/[0-9]{1,2})?$ && $source == *.* ]]; then
        ipv4_sources+="${ipv4_sources:+, }$source"
    elif [[ $source =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ && $source == *:* ]]; then
        ipv6_sources+="${ipv6_sources:+, }$source"
    else
        printf 'Invalid LOCAL_NETWORK address or CIDR: %s\n' "$source" >&2
        exit 1
    fi
done

if [[ $ipv6_enabled == false ]]; then
    ipv6_sources=
fi
if [[ -z $ipv4_sources && -z $ipv6_sources ]]; then
    exit 0
fi

# Use a free routing table as the mark for connections arriving on Docker's bridge.
reply_table=65536
while ((reply_table == wg_mark)) ||
    [[ -n $(ip -4 route show table "$reply_table" 2>/dev/null) ||
       -n $(ip -6 route show table "$reply_table" 2>/dev/null) ]]; do
    ((reply_table += 1))
done

setup_reply_routes() {
    local family=$1
    # Install connected routes before the default route that uses their gateway.
    ip "$family" -o route show table main |
        awk -v table="$reply_table" '
            /(^|[[:space:]])dev eth0([[:space:]]|$)/ {
                if ($1 == "default") defaults[++count] = $0
                else print "route replace table " table " " $0
            }
            END { for (i = 1; i <= count; i++) print "route replace table " table " " defaults[i] }
        ' | ip "$family" -batch -
    ip "$family" rule add priority 100 fwmark "$reply_table" lookup "$reply_table"
}

if [[ -n $ipv4_sources ]]; then
    setup_reply_routes -4
fi
if [[ -n $ipv6_sources ]]; then
    setup_reply_routes -6
fi

{
    cat <<NFT
add chain inet wireguard_killswitch mark_inbound { type filter hook prerouting priority mangle + 10; policy accept; }
add chain inet wireguard_killswitch route_replies { type route hook output priority mangle; policy accept; }
add rule inet wireguard_killswitch route_replies ct direction reply ct mark $reply_table meta mark set $reply_table
add rule inet wireguard_killswitch input iifname "eth0" meta mark $reply_table ct mark $reply_table ct direction original ct state { new, established } accept
add rule inet wireguard_killswitch output oifname "eth0" ct mark $reply_table ct direction reply ct state established accept
NFT
    if [[ -n $ipv4_sources ]]; then
        printf '%s\n' "add rule inet wireguard_killswitch mark_inbound iifname \"eth0\" ip saddr { $ipv4_sources } ct direction original ct state { new, established } ct mark set $reply_table meta mark set $reply_table"
    fi
    if [[ -n $ipv6_sources ]]; then
        printf '%s\n' "add rule inet wireguard_killswitch mark_inbound iifname \"eth0\" ip6 saddr { $ipv6_sources } ct direction original ct state { new, established } ct mark set $reply_table meta mark set $reply_table"
    fi
} | nft -f -
