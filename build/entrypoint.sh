#!/usr/bin/env bash
set -euo pipefail

die() { echo "$*" >&2; exit 1; }

# Only pass known settings to wg-quick. Never execute hooks or replace the DoH stub
prepare_config() {
    awk -v ipv6="$ipv6_enabled" '
        function fail(reason) {
            print "Invalid WireGuard config at line " NR ": " reason > "/dev/stderr"
            exit 1
        }
        {
            sub(/#.*/, "")
            gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            if ($0 == "") next
            if (tolower($0) ~ /^\[(interface|peer)\]$/) { print; next }

            eq = index($0, "=")
            key = tolower(substr($0, 1, eq - 1))
            sub(/[[:space:]]+$/, "", key)
            value = substr($0, eq + 1)
            sub(/^[[:space:]]+/, "", value)
            if (!eq || key !~ /^(privatekey|address|dns|listenport|fwmark|mtu|table|saveconfig|publickey|presharedkey|allowedips|endpoint|persistentkeepalive)$/)
                fail("unsupported directive or shell hook")
            if (key == "dns") next
            if (key == "endpoint") {
                if (value ~ /^\[[0-9a-fA-F:.]*:[0-9a-fA-F:.]*\]:[0-9]+$/) {
                    if (!ipv6) fail("IPv6 endpoint with IPv6 disabled")
                } else if (value !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/)
                    fail("Endpoint requires a literal IP address and port")
            }
            if (!ipv6 && (key == "address" || key == "allowedips")) {
                n = split(value, items, /[,[:space:]]+/)
                value = ""
                for (i = 1; i <= n; i++)
                    if (items[i] && items[i] !~ /:/)
                        value = value (value ? ", " : "") items[i]
                if (!value) next
            }
            print substr($0, 1, eq) " " value
        }
    '
}

start_wireguard() (
    shopt -s nullglob dotglob
    root=/etc/wireguard/configs
    [[ -d $root ]] || root=/configs
    configs=()
    for file in "$root"/*.conf; do
        [[ -f $file && -r $file ]] && configs+=("$file")
    done
    ((${#configs[@]})) || die "No readable WireGuard .conf files in $root"

    umask 077
    dir=$(mktemp -d /run/wireguard.XXXXXX)
    trap 'rm -f -- "$dir/wg0.conf"; rmdir -- "$dir"' EXIT
    prepare_config < "${configs[RANDOM % ${#configs[@]}]}" > "$dir/wg0.conf"
    
    WG_ENDPOINT_RESOLUTION_RETRIES=0 wg-quick up "$dir/wg0.conf" 2>/dev/null ||
        die "WireGuard setup failed. Check config, kernel support, capabilities and sysctls."
)

# Copy only bridge routes, installing connected routes before their gateways
reply_routes() {
    local family=$1 mark=$2
    ip "$family" -o route show table main | awk -v table="$mark" '
        / dev eth0( |$)/ {
            route = "route replace table " table " " $0
            if ($1 == "default") defaults[++n] = route
            else print route
        }
        END { for (i = 1; i <= n; i++) print defaults[i] }
    ' | ip "$family" -batch -
    ip "$family" rule add priority 100 fwmark "$mark" lookup "$mark"
}

parse_networks() {
    local source bits minimum entries
    local error="LOCAL_NETWORK requires comma-separated RFC 1918 or IPv6 ULA addresses or subnets"
    [[ $LOCAL_NETWORK != *$'\n'* && $LOCAL_NETWORK != *, ]] || die "$error"
    IFS=, read -ra entries <<< "$LOCAL_NETWORK"
    for source in "${entries[@]}"; do
        if [[ $source =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]{1,2}))?$ ]]; then
            bits=${BASH_REMATCH[3]:-32}
            case $source in
                10.*) minimum=8 ;;
                172.1[6-9].*|172.2[0-9].*|172.3[01].*) minimum=12 ;;
                192.168.*) minimum=16 ;;
                *) die "$error" ;;
            esac
            ((10#$bits >= minimum && 10#$bits <= 32)) || die "$error"
            ipv4_sources+="${ipv4_sources:+, }$source"
        elif [[ $source =~ ^[fF][cCdD][0-9a-fA-F]{2}:[0-9a-fA-F:]+(/([0-9]{1,3}))?$ ]]; then
            bits=${BASH_REMATCH[2]:-128}
            ((10#$bits >= 7 && 10#$bits <= 128)) || die "$error"
            if ((ipv6_enabled)); then ipv6_sources+="${ipv6_sources:+, }$source"; fi
        else
            die "$error"
        fi
    done
}

allow_inbound() {
    local mark=65536 family sources
    while ((mark == fwmark)) || [[ -n $(ip -4 route show table "$mark" 2>/dev/null) ||
                                  -n $(ip -6 route show table "$mark" 2>/dev/null) ]]; do
        ((mark += 1))
    done
    [[ -z $ipv4_sources ]] || reply_routes -4 "$mark"
    [[ -z $ipv6_sources ]] || reply_routes -6 "$mark"

    {
        cat <<NFT
table $table {
    chain mark_inbound {
        type filter hook prerouting priority mangle + 10; policy accept;
        meta l4proto != { tcp, udp } return
        udp dport $listen_port return
    }
    chain route_replies {
        type route hook output priority mangle; policy accept;
        ct direction reply ct mark $mark meta mark set $mark
    }
    # The output hook still sees the initial route (often wg0). Check the
    # final interface after the reply mark has triggered a new route lookup.
    chain check_replies {
        type filter hook postrouting priority filter; policy accept;
        ct direction reply ct mark $mark oif != "eth0" drop
    }
}
add rule $table input iif "eth0" meta mark $mark ct mark $mark ct direction original ct state { new, established } accept
NFT
        for family in ip ip6; do
            if [[ $family == ip ]]; then sources=$ipv4_sources; else sources=$ipv6_sources; fi
            [[ -n $sources ]] || continue
            cat <<NFT
add rule $table mark_inbound iif "eth0" $family saddr { $sources } ct direction original ct state { new, established } ct mark set $mark meta mark set $mark
add rule $table output $family daddr { $sources } meta mark $mark ct mark $mark ct direction reply ct state established accept
NFT
        done
    } | nft -f -
}

allow_tunnel() {
    local endpoints addresses endpoint family address port cidr
    endpoints=$(wg show wg0 endpoints)
    addresses=$(ip -o address show dev wg0 scope global)
    [[ -n $endpoints && -n $addresses && $listen_port != 0 && $fwmark != off ]] ||
        die "Missing WireGuard peer, tunnel address, listen port or firewall mark"

    {
        # Pin kernel-normalized endpoints before any traffic can cause roaming
        while read -r _ endpoint; do
            if [[ $endpoint =~ ^\[([a-f0-9:]+)\]:([0-9]+)$ ]]; then
                family=ip6
            elif [[ $endpoint =~ ^([0-9.]+):([0-9]+)$ ]]; then
                family=ip
            else
                die "Every peer must have a fixed endpoint"
            fi
            address=${BASH_REMATCH[1]}
            port=${BASH_REMATCH[2]}
            cat <<NFT
add rule $table output oif "eth0" $family daddr $address udp dport $port udp sport $listen_port meta mark $fwmark ct mark set meta mark accept
add rule $table input iif "eth0" $family saddr $address udp sport $port udp dport $listen_port ct mark $fwmark ct direction reply ct state established accept
NFT
        done <<< "$endpoints"

        cat <<NFT
add rule $table input iif "wg0" ct state { established, related } accept
add rule $table input iif "eth0" ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
add rule $table output oif "eth0" ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
add chain $table local_dns
add rule $table local_dns meta l4proto { tcp, udp } th dport 53 accept
add rule $table local_dns meta l4proto { tcp, udp } th sport 53 ct direction reply ct state established accept
add rule $table input iif "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 jump local_dns
add rule $table output oif "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 jump local_dns
add rule $table output meta l4proto { tcp, udp } th dport { 53, 853, 8853, 9953 } drop
NFT
        # A socket bound to an eth0 address must not send that address inside wg0.
        while read -r _ _ family cidr _; do
            case $family in
                inet) family=ip ;;
                inet6) family=ip6 ;;
                *) die "Unexpected tunnel address family" ;;
            esac
            echo "add rule $table output oif wg0 $family saddr ${cidr%/*} accept"
        done <<< "$addresses"
    } | nft -f -
}

table="inet wireguard_killswitch"
nft -f - <<NFT
add table $table
flush table $table
table $table {
    chain input { type filter hook input priority filter; policy drop; }
    chain output { type filter hook output priority filter; policy drop; }
    chain forward { type filter hook forward priority filter; policy drop; }
}
NFT
rm -f /run/wireguard.ready
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf

case "${IPV6_ENABLED-true}" in
    true|1) ipv6_enabled=1 ;;
    false|0)
        ipv6_enabled=0
        nft -f - <<NFT
add rule $table input meta nfproto ipv6 drop
add rule $table output meta nfproto ipv6 drop
NFT
        ;;
    *) die "IPV6_ENABLED must be true, false, 1, or 0" ;;
esac
ipv4_sources=
ipv6_sources=
[[ -z ${LOCAL_NETWORK-} ]] || parse_networks

start_wireguard
fwmark=$(wg show wg0 fwmark)
if [[ $fwmark == off ]]; then
    wg set wg0 fwmark 51820
    fwmark=$(wg show wg0 fwmark)
fi
listen_port=$(wg show wg0 listen-port)
allow_tunnel
[[ -z $ipv4_sources$ipv6_sources ]] || allow_inbound

# Drop privileges before starting either child
touch /run/wireguard.ready
exec setpriv --no-new-privs --bounding-set=-all --reuid=65534 --regid=65534 --clear-groups -- \
    /sbin/tini -g -- bash -ec '
        dnscrypt-proxy -config /etc/dnscrypt-proxy.toml &
        resolver=$!
        "$@" &
        child=$!
        trap "kill $resolver $child 2>/dev/null || true" EXIT
        wait -n -p stopped "$resolver" "$child"
        [[ $stopped == "$child" ]]
    ' -- "$@"
