# Ubuntu Server setup • isolated guests only

## Application on an existing PC1

On the tested guest the project is in ~/netfault and the Python environment is .venv. Use the README to run it. The following installation procedure is for a new copy.

Use a separate staging environment with the same Linux architecture and Python version to prepare a wheel directory with `python3 -m pip download -r requirements.txt -d wheels`. Transfer the source and wheels using read-only media. On PC1 with Ubuntu 24.04, Python 3.12 and the system packages listed below, run

~~~bash
cd ~/netfault
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-index --find-links wheels -r requirements.txt
python -m unittest discover -s tests -v
ip -br addr
ip route
resolvectl dns
python app.py diagnose WEB1
~~~

The installed PC1 environment used --system-site-packages to reuse Ubuntu dependencies. Check the device names, service marker and addresses against config/network.yaml. Set your own VM MACs or omit the optional mac fields when cloning. Reserve the DHCP addresses. Keep off-lab adapters disconnected.

Run as the normal guest user. Capture invokes noninteractive sudo for timeout and tcpdump with privilege drop. Local rules use sudo -n nft list ruleset. If permitted by existing policy, authenticate from the CLI with sudo -v immediately before a capture. A different terminal or web worker may have no cached authority. Missing access appears as unavailable. Do not grant unrestricted sudo on timeout or run Flask as root. For a restricted account leave capture and firewall unchecked unless an administrator provides access.

State, including events.log, history.db and UUID-named PCAPs, lives under ~/.local/state/netfault. Back up that directory and the application before snapshot restoration. The original Phase 1 snapshots predate the application. The local Flask development server is for isolated demos only. Stop it with Ctrl+C.

## Fresh guest provisioning

These commands are for future deployment on fresh lab consoles. Do not run them on Windows, the GNS3 management VM or existing coursework machines. Use [the port map](gns3_topology.md). All examples assume Ubuntu Server 24.04 LTS, networkd and Bash.

## 1 • Prepare offline-capable guests

Install seven separate minimal systems from the Ubuntu Server ISO, named r1, r2, pc1, pc2, pc3, dns1 and web1. Use unique local accounts and machine IDs. During provisioning only, use one temporary NAT adapter with no lab connections. Install packages before disconnecting. Decline non-root capture when prompted unless implementing a separate limited capture policy. Use Wireshark on the workstation for saved files.

~~~bash
sudo apt update
sudo apt install -y iproute2 iputils-ping iputils-tracepath traceroute dnsutils curl tcpdump tshark nftables python3 python3-venv python3-pip python3-scapy
# R1, R2 and DNS1 only
sudo apt install -y dnsmasq
sudo systemctl disable --now dnsmasq
# WEB1 only
sudo apt install -y nginx
sudo systemctl disable --now nginx
~~~

Run only the blocks for the guest's role. Stage any future Python dependencies offline before an experiment. Shut down, disconnect NAT and wire the GNS3 project. Use console access throughout. Never attach a provisioning NIC while lab DHCP is active.

## 2 • Map interfaces and replace the installer network profile

Run ip -br link and ip -br addr. Match MACs to VirtualBox. Examples use enp0s3 for LAN and enp0s8 for transit. Substitute actual names throughout. Record PC1, PC2 and PC3 LAN MACs for section 4. Check sudo netplan get. On these new guests only, preserve installer profiles outside Netplan's input directory before replacing them.

~~~bash
sudo install -d -m 700 /root/netfault-original
sudo cp -a /etc/netplan /root/netfault-original/
# If cloud-init manages networking, disable only its network rendering
if [ -d /etc/cloud/cloud.cfg.d ]; then
  echo 'network: {config: disabled}' | sudo tee /etc/cloud/cloud.cfg.d/99-netfault-network.cfg
fi
sudo install -d -m 700 /root/netfault-original/retired
sudo mv /etc/netplan/*.yaml /root/netfault-original/retired/
sudo install -m 600 /dev/null /etc/netplan/60-netfault.yaml
sudoedit /etc/netplan/60-netfault.yaml
~~~

Perform the backup once. Skip mv if there are no YAML files. Choose exactly one profile below. Use spaces. Apply from console with sudo netplan generate then sudo netplan try and confirm after verifying ip -br addr and ip route. If invalid, correct the file before reboot. See [Ubuntu network configuration](https://ubuntu.com/server/docs/explanation/networking/configuring-networks/).

### R1

~~~yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      addresses: [192.168.10.1/24]
    enp0s8:
      addresses: [10.0.0.1/30]
      routes:
        - to: 192.168.20.0/24
          via: 10.0.0.2
~~~

### R2

~~~yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      addresses: [192.168.20.1/24]
    enp0s8:
      addresses: [10.0.0.2/30]
      routes:
        - to: 192.168.10.0/24
          via: 10.0.0.1
~~~

### DNS1

~~~yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      addresses: [192.168.10.10/24]
      routes:
        - to: default
          via: 192.168.10.1
      nameservers:
        addresses: [192.168.10.10]
~~~

### WEB1

~~~yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      addresses: [192.168.20.10/24]
      routes:
        - to: default
          via: 192.168.20.1
      nameservers:
        addresses: [192.168.10.10]
~~~

### PC1, PC2 and PC3

~~~yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: true
      dhcp-identifier: mac
~~~

## 3 • Enable forwarding on R1 and R2 only

~~~bash
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/90-netfault.conf
sudo sysctl -p /etc/sysctl.d/90-netfault.conf
sudo nft list ruleset
ip route
~~~

Use a clean baseline allowing forwarding between lab NICs. If a policy blocks forwarding, review it before proceeding. Do not flush rules or enable masquerading. Check R1 can ping 10.0.0.2 and R2 can ping 10.0.0.1.

## 4 • Configure dnsmasq

On each indicated guest back up /etc/dnsmasq.conf to /root/netfault-original/ and replace its contents with the corresponding block using sudoedit. Replace uppercase MAC placeholders with real colon-separated addresses. Keep systemd-resolved on its stub. Binding only the LAN avoids wildcard DNS listeners. Check for competing services with sudo ss -luntp.

**R1** • DHCP plus a control record available via explicit queries only

~~~ini
interface=enp0s3
except-interface=lo
bind-dynamic
no-resolv
no-hosts
local=/company.test/
host-record=web.company.test,192.168.20.10
dhcp-range=192.168.10.100,192.168.10.149,255.255.255.0,12h
dhcp-host=PC1_MAC,192.168.10.101
dhcp-host=PC2_MAC,192.168.10.102
dhcp-option=option:router,192.168.10.1
dhcp-option=option:dns-server,192.168.10.10
~~~

**R2** • DHCP only

~~~ini
port=0
interface=enp0s3
except-interface=lo
bind-dynamic
dhcp-range=192.168.20.100,192.168.20.149,255.255.255.0,12h
dhcp-host=PC3_MAC,192.168.20.101
dhcp-option=option:router,192.168.20.1
dhcp-option=option:dns-server,192.168.10.10
~~~

**DNS1** • Private records without upstream forwarding

~~~ini
interface=enp0s3
except-interface=lo
bind-dynamic
no-resolv
no-hosts
local=/company.test/
host-record=web.company.test,192.168.20.10
host-record=dns1.company.test,192.168.10.10
~~~

On each of these three nodes run the following after editing. Validate the loaded service and its listeners as well as syntax. See the [dnsmasq manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html).

~~~bash
sudo dnsmasq --test && sudo systemctl enable --now dnsmasq
systemctl is-active dnsmasq
sudo ss -luntp
sudo journalctl -u dnsmasq -n 20 --no-pager
~~~

Start clients after the appropriate router is ready. Verify leases on the routers with sudo cat /var/lib/misc/dnsmasq.leases. On clients check networkctl status enp0s3 and resolvectl status enp0s3. Renew with sudo networkctl renew enp0s3 if startup preceded DHCP. Only DNS1 should be advertised.

## 5 • WEB1

Use the packaged default site on this fresh guest. The explicit index.html takes precedence over the packaged welcome page in the default Ubuntu configuration.

~~~bash
echo 'NetFault WEB1 baseline' | sudo tee /var/www/html/index.html
sudo nginx -t && sudo systemctl enable --now nginx
curl --noproxy '*' -i http://127.0.0.1/
sudo ss -lntp
~~~

Require TCP 80 listening on the LAN and the marker in the response. Check DNS1 permits UDP and TCP 53, router LAN DHCP UDP 67/68, and diagnostic ICMP on all nodes. Do not change host firewall settings. Continue to [acceptance](testing_results.md).

## Recovery and privilege boundary

Use ordinary accounts for queries and probes. Reserve sudo for the documented guest setup, protected rules, logs and bounded capture. Do not run future web code as root. Never add a web account to a broad sudo group. To discard a failed build, power down the isolated guests and revert their pre-lab snapshots or rebuild from fresh media. To undo networking alone, retire 60-netfault.yaml, restore original YAML files, undo the added cloud-init override if created and revalidate from console. Keep temporary NAT disconnected until all lab links are removed.
