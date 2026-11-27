#!/bin/sh
set -eu
# The browser shares this namespace but does NOT receive NET_ADMIN.
# Only this trusted, separate sidecar can change these rules.
iptables -P INPUT DROP
iptables -P OUTPUT DROP
iptables -P FORWARD DROP
ip6tables -P INPUT DROP
ip6tables -P OUTPUT DROP
ip6tables -P FORWARD DROP
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 5800 -j ACCEPT
# Docker rewrites embedded DNS to high ports before the filter table.
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -p udp --dport 53 -j DROP
iptables -A OUTPUT -p tcp --dport 53 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -d "${TOR_IP:?}" -p tcp --dport 9050 -j ACCEPT
touch /tmp/ready
exec sleep infinity
