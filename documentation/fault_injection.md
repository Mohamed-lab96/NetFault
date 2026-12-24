# Reversible GNS3 experiments

Use only the isolated NetFault-Baseline consoles. Keep physical, bridged, NAT, VPN and cloud connections out of the topology. Use a single fault at a time. Verify hostnames, interfaces, routes and services first. Save any prior work. The application itself never changes network state.

## Repeat this procedure for every case

1. On PC1 use `cd ~/netfault && source .venv/bin/activate`. Run the checks below and collect a clean baseline. Save the ID. Stop if the baseline is already degraded.
2. Keep a console open on the named node. Record its prior state. Schedule the matching undo command before changing anything. The lab test used a separate 180-second systemd timer per affected node. For example on DNS1 for case 8, use `sudo systemd-run --unit=nfrestore8 --on-active=180s /bin/sh -c 'systemctl start dnsmasq'`. Use unique unit names. Check the timer is active. If it fires during collection discard the sample.
3. Introduce only the stated change. On PC1 run `python app.py diagnose WEB1 --capture --count 6 --interval 0.25`. For case 6 use 28 probes. Record the ID and inspect `python summary.py`. Save the JSON and PCAP before resetting any VM.
4. Immediately restore the recorded state even if diagnosis fails. After confirming manual restoration stop the matching timer, for example `sudo systemctl stop nfrestore8.timer`. Verify the altered setting on its own guest. Recheck PC1 with the block below. If a check fails, stop the sequence and investigate. Rerun the full baseline at the end.

~~~bash
resolvectl dns enp0s3
ip route get 192.168.20.10
dig +short @192.168.10.10 web.company.test
curl --noproxy '*' -fsS --max-time 5 http://192.168.20.10/
ping -c 2 -M do -s 1472 192.168.20.10
~~~

Expect DNS1, next hop 192.168.10.1, answer 192.168.20.10, NetFault WEB1 baseline and both replies. These checks sample recovery and do not guarantee sustained performance.

## 1 · Wrong resolver on PC1

Confirm the original DNS comes from DHCP with no custom overrides. Run `sudo resolvectl dns enp0s3 192.168.20.10` and `sudo resolvectl flush-caches`. WEB1 has no DNS service. Run `timeout 5 resolvectl query web.company.test` to demonstrate the client symptom. The application skips the unapproved resolver and compares both authorised servers. Restore using `sudo resolvectl revert enp0s3`, `sudo networkctl reconfigure enp0s3` and `sudo resolvectl flush-caches`.

## 2 · Wrong next hop on PC1

Confirm .250 is reserved and unused and DHCP uses metric 100. Run `sudo ip route add default via 192.168.10.250 dev enp0s3 metric 5`. Lower metric wins. Inspect `ip route get 192.168.20.10`. The safety check should skip downstream probes. Remove only the added entry with `sudo ip route del default via 192.168.10.250 dev enp0s3 metric 5`.

## 3 · Duplicate secondary address on R1 and DNS1

Reserve 192.168.10.230 outside DHCP. Verify it is unused. Add `sudo ip addr add 192.168.10.230/32 dev enp0s3` on both devices. During PC1 capture induce ordinary ARP resolution for this test address from a second PC1 shell or start the following background loop immediately before diagnosis.

~~~bash
(for i in $(seq 1 12); do
  sudo ip neigh del 192.168.10.230 dev enp0s3 2>/dev/null
  ping -c 1 -W 1 192.168.10.230 >/dev/null
  sleep .6
done) &
~~~

Look for two senders in Wireshark with `arp.src.proto_ipv4 == 192.168.10.230`. WEB1 may still work. Remove the alias on both nodes with `sudo ip addr del 192.168.10.230/32 dev enp0s3`. Confirm it disappeared from both.

## 4 · HTTP policy on WEB1

Check `sudo nft list tables` first. Abort if netfault_test already exists. The temporary rule affects PC1's HTTP requests only.

~~~bash
sudo nft add table inet netfault_test
sudo nft 'add chain inet netfault_test input { type filter hook input priority -10; policy accept; }'
sudo nft add rule inet netfault_test input ip saddr 192.168.10.101 tcp dport 80 counter reject with icmp type admin-prohibited
~~~

After collecting, inspect `sudo nft list table inet netfault_test` for a counter increment. Compare with `icmp.type == 3 && icmp.code == 13`. Undo with `sudo nft delete table inet netfault_test`. Never flush other tables.

## 5 · Missing route on R1

Record `ip route`. Remove the lab route with `sudo ip route del 192.168.20.0/24 via 10.0.0.2 dev enp0s8`. Compare gateway replies with target replies and traceroute. Restore using `sudo ip route replace 192.168.20.0/24 via 10.0.0.2 dev enp0s8 proto static`.

## 6 · Loss on WEB1

Verify `tc qdisc show dev enp0s3` shows the default uncustomised fq_codel. Run `sudo tc qdisc add dev enp0s3 root netem loss 25%`. Observe the 28-packet sample. Random loss varies and can also affect HTTP and traceroute. Remove with `sudo tc qdisc del dev enp0s3 root` and verify the default returned. If netem is absent install matching Ubuntu kernel modules offline during provisioning.

## 7 · Reduced transit MTU on R1

Verify the initial 1500-byte MTU. Run `sudo ip link set dev enp0s8 mtu 1300`. Compare DF results and filter for `icmp.type == 3 && icmp.code == 4`. Restore using `sudo ip link set dev enp0s8 mtu 1500`. On PC1 use `sudo ip route flush cache` if the reduced path MTU persists.

## 8 · DNS outage on DNS1

Verify dnsmasq is active and run `sudo systemctl stop dnsmasq`. Compare the primary UDP and TCP queries with R1's independent response and direct HTTP. Restore with `sudo systemctl start dnsmasq` and verify `systemctl is-active dnsmasq`.
