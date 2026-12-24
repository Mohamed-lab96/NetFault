# GNS3 deployment plan

## Preflight

Use the local GNS3 server for built-in switches and VirtualBox guests. Keep the management VM separate. Confirm the lab networks do not overlap with any host, VPN or virtual network before starting. Keep the lab disconnected from external networks.

Budget about 9 GiB available before full startup, one vCPU each, 12 GiB dynamically allocated disk each, 2 GiB RAM during one installation at a time. These are planning estimates. Monitor paging and increase guest memory if needed. Close unused workloads first. If capacity stays limited, run subsets or use a larger host. Do not interpret scheduling delays under memory pressure as link faults.

## Physical and logical layout

~~~text
PC1 ─┐                                      ┌─ PC3
PC2 ─┼─ SW1 ─ R1 ───── 10.0.0.0/30 ─── R2 ─ SW2
DNS1 ┘                                      └─ WEB1
      192.168.10.0/24                192.168.20.0/24
~~~

| Link | First end | Second end |
|---|---|---|
|1|SW1 e0|R1 adapter 1 LAN|
|2|SW1 e1|PC1 adapter 1|
|3|SW1 e2|PC2 adapter 1|
|4|SW1 e3|DNS1 adapter 1|
|5|R1 adapter 2 transit|R2 adapter 2 transit|
|6|SW2 e0|R2 adapter 1 LAN|
|7|SW2 e1|PC3 adapter 1|
|8|SW2 e2|WEB1 adapter 1|

| Device | Address | Next hop or role |
|---|---|---|
|R1|192.168.10.1/24 and 10.0.0.1/30|192.168.20.0/24 via 10.0.0.2, LAN 1 DHCP and independent control DNS|
|R2|192.168.20.1/24 and 10.0.0.2/30|192.168.10.0/24 via 10.0.0.1, LAN 2 DHCP|
|PC1, PC2|192.168.10.101 and .102 /24 by reservation|192.168.10.1|
|DNS1|192.168.10.10/24|192.168.10.1|
|PC3|192.168.20.101/24 by reservation|192.168.20.1|
|WEB1|192.168.20.10/24|192.168.20.1|
|SW1, SW2|No IP|Separate untagged switches|

Use .100–.149 for DHCP on each LAN, excluding fixed infrastructure. Bind reservations to unique virtual MACs. No DHCP relay is required. Transit .0 and .3 are network and broadcast. Neither router needs a default route. DNS1 alone is advertised. R1 answers an independent static copy for explicit testing only. Keep both copies synchronized. Use web.company.test to avoid multicast resolution of .local ([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762.html), [RFC 2606](https://www.rfc-editor.org/info/rfc2606/)).

## Build sequence

1. Prepare fresh guests per [installation](installation.md). Leave Ubuntu1, Ubuntu2 and FreeBSD untouched. Shut down guests fully, remove installation media and detach temporary NAT. Keep adapter slots enabled with attachment **Not attached**. Use Intel PRO/1000 MT Desktop consistently. Record adapter MACs.
2. Create a blank GNS3 project named NetFault-Baseline. Under Edit → Preferences → VirtualBox VMs → New select the local server and each dedicated VM. Use unique names such as NF-R1. Use the original dedicated guest without linked clones so its MAC and disk changes persist. In template network settings specify two adapters for routers and one for endpoints. Allow GNS3 to use configured adapters only on these dedicated, disconnected guests if required. Use the VirtualBox console for interactive setup.
3. Place the seven templates once each. Add two built-in Ethernet switches on the same local compute, all used ports access VLAN 1. Wire the eight rows above with nodes stopped. First GNS3 Ethernet port corresponds to VirtualBox adapter 1. Confirm by MAC inside Linux. No Cloud, NAT node, physical NIC, management link or extra adapter belongs on this canvas.
4. Start from GNS3, never independently from VirtualBox during a run. Verify adapter attachments are isolated GNS3 links. Start R1 and PC1 for the first DHCP test. Add DNS1 for local resolution. Add R2 and WEB1 for the routed service test. Add PC2 and PC3 for complete acceptance. Configure each router before starting its clients. Stop if GNS3 cannot bind an adapter or if unexpected DHCP offers appear.
5. After [acceptance](testing_results.md), shut down cleanly and snapshot each dedicated VM with the same baseline label. Back up project and VM disks separately. A GNS3 project alone does not package these external guests.

## Packet walk

PC1 first ARPs for DNS1 and queries it locally. For WEB1 the /24 prefix selects the default route. PC1 ARPs for R1, not WEB1. R1 decrements TTL and forwards toward 10.0.0.2. R2 uses its connected LAN and ARPs for WEB1. The reply uses WEB1's gateway R2 and R2's static route via R1. IP endpoints remain unchanged, Ethernet addresses change on each segment. PC3 reaches WEB1 directly but needs both routers for DNS1. This makes PC3 a useful comparison. A PC1 capture cannot see every switched unicast. Capture the transit link and WEB1 link separately to localize drops.

See [GNS3 emulator choices](https://docs.gns3.com/docs/emulators/which-emulators-should-i-use) for platform context. Local adapter binding remains a deployment check.
