# NetFault

This copy omits hardware addresses. Add optional MAC baselines locally and use your own DHCP reservations. The measured runs used the original local inventory.

Diagnose an isolated IPv4 lab from Ubuntu Server. Start with a symptom, collect evidence on PC1, then compare plausible explanations. Each report includes the observations behind the conclusion and the next manual check.

[Setup](documentation/installation.md) · [How it works](documentation/architecture.md) · [Lab design](documentation/gns3_topology.md) · [Fault guide](documentation/fault_injection.md) · [Measured results](documentation/testing_results.md)

## Run on the prepared PC1

Open NetFault-Baseline in GNS3. Start R1 and R2, DNS1 and WEB1, then PC1. The switches start automatically. Leave the extra clients off for the five-guest demo. Open PC1's console, sign in and run

~~~bash
cd ~/netfault
source .venv/bin/activate
python app.py diagnose WEB1 --capture
python app.py history
~~~

Copy a run ID from history and substitute it below.

~~~bash
python app.py export RUN_ID html > report.html
python app.py export RUN_ID json > report.json
python summary.py
python -m unittest discover -s tests -v
~~~

For a shorter check use `python app.py diagnose 192.168.20.10 --modules ping,trace,tcp --count 8 --interval 0.5`. To use the local dashboard run `python app.py serve` and open http://127.0.0.1:5050 on the same Linux machine. The isolated PC1 console is text-only. Windows localhost is separate. Use the offline reports on Windows for the demo. Never bridge a lab to expose the dashboard.

## Five-minute demonstration after boot

1. Sketch PC1 → SW1 → R1 → R2 → SW2 → WEB1. Explain why DNS1 shares PC1's LAN. Run a baseline with capture.
2. Open a saved result. Compare the configured DNS server with the direct queries and compare HTTP by address with the expected page marker.
3. Follow scenario 8 in the [guide](documentation/fault_injection.md). Keep WEB1 running. Show how the control answer and HTTP response narrow the cause. Restore DNS and repeat.
4. Open the associated PCAP in Wireshark. Match `frame.number` with the report references. Filter with `dns || icmp || tcp.port == 80`. Discuss what a client-side capture cannot establish.
5. Compare the two reports and show recovery. Power off clients first with `sudo systemctl poweroff`, then servers and routers. Wait for Powered Off before closing GNS3.

## Boundaries

Only named inventory targets, fixed services, private IPv4 networks and one interface are supported. The application does not apply fixes. Keep raw PCAPs, reports, databases, virtual disks, seed media and credentials private. Review even summaries before sharing. A healthy result covers the selected checks and time window. Confidence is qualitative.

Python 3.10+ · Flask · SQLite · Scapy · Linux network tools · GNS3 · VirtualBox
