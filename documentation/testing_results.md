# Live test record

Ubuntu Server 24.04 on PC1, GNS3 local compute and VirtualBox. R1, R2, WEB1 and DNS1 were running with both switches. PC2 and PC3 were left off to conserve memory. All cases targeted WEB1 on the same routed path from PC1.

| Case | Headline | Confidence | Echo loss | Mean ms | HTTP | Frames |
|---|---|---|---:|---:|---|---:|
| Before | Healthy | High | 0% | 21.87 | 200 | 68 |
| 1 | DNS configuration | High | 0% | 19.03 | 200 | 62 |
| 2 | Default gateway | High | Skipped | — | Skipped | 16 |
| 3 | Duplicate IP | High | 0% | 21.22 | 200 | 87 |
| 4 | Firewall policy | High | 0% | 20.70 | Failed | 50 |
| 5 | Routing | Medium | 100% | — | Failed | 51 |
| 6 | Packet loss | Medium | 25% | 20.85 | 200 | 96 |
| 7 | Path MTU | High | 0% | 18.94 | 200 | 62 |
| 8 | DNS service | High | 0% | 21.99 | 200 | 48 |
| After | Healthy | High | 0% | 20.45 | 200 | 68 |

## Interpreting the evidence

- The first baseline used six echoes at 0.5 seconds. Later runs used six at 0.25 seconds except case 6, which used 28. The endpoints and DF sizes remained fixed. Means describe received echoes only. Differences between the two healthy samples do not demonstrate a speed improvement.
- **1** The client lookup returned connection refused with WEB1 configured as resolver. NetFault skipped queries to that unapproved DNS address. Both intended resolvers answered directly. This distinguished a local override from a server outage.
- **2** The lower metric selected .250 over .1. The guard skipped routed target checks. Reporting 100% loss would misrepresent a test that never ran.
- **3** Two ARP senders repeatedly claimed the reserved secondary address. WEB1 remained functional. This finding concerned a distinct host address on the LAN.
- **4** Only HTTP failed. The nftables test counter on WEB1 recorded one 60-byte packet. The capture contained an administrative rejection.
- **5** R1 replied but the target did not. The last responding hop was 192.168.10.1. Traceroute was inconclusive about the destination and tracepath timed out. R1's deliberately removed route was known to the operator. Client observations alone cannot prove exactly which route was absent.
- **6** Seven of 28 replies were missing. Both DF sizes also showed loss, weakening the MTU explanation. The configured netem rate was 25%. Future samples will vary.
- **7** Echo worked. All 1472-byte DF probes failed while the small probes worked. One fragmentation-needed event was captured.
- **8** DNS1 still responded to ping but both primary DNS transports failed. R1 and direct HTTP remained available. Stopping dnsmasq was the known cause. A selective DNS filter could look similar to PC1.

## Verification and recovery

After every case the operator harness restored the changed state and checked the intended DNS setting, selected next hop, DNS1 A answer, direct HTTP marker and two full-size DF replies. All eight recovery gates passed. The final complete investigation was healthy. Follow-up inspection found the static routes, 1500-byte transit interfaces, default WEB1 queue and active DNS and nginx services. The temporary firewall table and duplicate addresses were absent.

Seven unittest methods passed on Windows Python 3.10 and Ubuntu Python 3.12. The tests cover input restrictions, parsing, timeouts, rule cases, routing guard, HTTP and database behaviour and synthetic offline packets. On PC1 the loopback server returned 200 for overview, run, history, network, captures, a real result and its PCAP. On Windows the five list/form pages and all ten results with HTML and JSON exports rendered in the Flask test client. Each copied PCAP matched its recorded SHA-256 digest and reproduced the stored count map. TShark completed on every run.

The raw files are kept separately because they contain packet payloads, timestamps, addresses and host details. This is one controlled trial per scenario on a single path. It is not a statistical accuracy estimate, a load test or a browser usability study. Use the [replay procedure](fault_injection.md) to repeat each case.
