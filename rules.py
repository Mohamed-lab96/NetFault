"""Rank independent hypotheses by evidence specificity, retaining secondary issues."""
def correlate(e:dict,c:dict)->list:
    out=[]
    def row(k): return e.get(k,{})
    def ok(k): return row(k).get('state')=='pass'
    def bad(k): return row(k).get('state') in ('fail','timeout')
    def add(category,why,action,keys,confidence='High'):
        out.append(dict(category=category,confidence=confidence,reason=why,action=action,
                        evidence=[k for k in keys.split() if k in e]))
    cfg=row('config')
    if bad('config'):
        if not cfg['up']:
            add('Interface down','The client link is down.','Check SW1 cabling and link state.','config links')
        elif not cfg['ip_ok'] or not cfg['prefix_ok']:
            add('Address configuration','Client address or mask differs from '+cfg['expected'],'Verify the DHCP reservation, lease and prefix.','config addresses lease')
        elif not cfg['default'] or cfg['bad_route']:
            add('Default gateway',f"Selected via {cfg['via']}, expected {cfg['expected_gateway']}. Default route may be missing.",'Check DHCP router option and route metrics.','routes selected config guard')
        else:
            add('Routing','Target route missing.','Inspect local routes.','routes selected','Medium')
    if bad('resolver_check'):
        add('DNS configuration','First resolver differs from inventory.','Check DHCP option 6 and link overrides.','resolver_check resolver primary control tcp')
    if bad('primary'):
        if row('primary').get('rcode') in ('NXDOMAIN','NOERROR'):
            add('DNS record','Expected A record absent or different.','Compare zone data and cached answers.','primary control dns_tcp')
        elif bad('dns_ping') and bad('dns_tcp'):
            add('DNS reachability','Both DNS transports and echo failed.','Check DNS1 link and neighbour state.','dns_ping primary dns_tcp arp','Medium')
        else:
            add('DNS service','Primary query failed. Service failure or DNS filtering is possible.','Check dnsmasq, port 53 policy and logs.','primary control dns_ping dns_tcp tcp',
                'High' if ok('control') and ok('dns_ping') and bad('dns_tcp') else 'Medium')
    pkt=row('capture').get('counts',{})
    for addr,macs in row('capture').get('claims',{}).items():
        if len(macs)>1:
            add('Duplicate IP',addr+' has multiple ARP senders.','Verify assignments and exclude proxy ARP or failover.','capture arp','High' if min(macs.values())>=2 else 'Medium')
    arp=row('arp')
    if arp.get('changed'):
        add('ARP change','Neighbour MAC differs from prior or known value.','Compare NIC inventory and recent replacements.','arp neighbors_before neighbors_after','Medium')
    if arp.get('unresolved'):
        add('ARP unresolved','Incomplete or failed neighbour entries may be stale.','Check relevance to next hop and check VLAN and link.','arp gateway','Low')
    ping=row('ping')
    loss=ping.get('loss')
    t=row('tcp')
    if bad('tcp') and (pkt.get('prohibited') or t.get('reason')=='administratively prohibited'):
        add('Firewall policy','HTTP failed with administrative rejection evidence.','Confirm the matching rule counter on the path.','tcp ping capture nft')
    elif loss==100 and ok('gateway') and not ok('tcp'):
        add('Routing' if pkt.get('unreachable') or '!N' in row('trace').get('stdout','') else 'Downstream reachability',
            'Gateway answered but target did not. Last responding hop '+str(row('trace').get('last')),
            'Compare forward and return routes and target link.','trace ping gateway capture tcp','Medium')
    elif bad('tcp'):
        add('HTTP service' if t.get('connected') or t.get('reason')=='refused' else 'TCP reachability',
            'HTTP check failed with '+str(t.get('reason')),'Check listener, virtual host and ACLs. Silence alone cannot prove a firewall drop.','tcp ping capture','Medium')
    elif loss==100 and ok('tcp'):
        add('ICMP only','HTTP answered despite echo loss.','Check ICMP policies and rate limits.','tcp ping','Medium')
    if bad('gateway') and not ok('ping'):
        add('Gateway reachability','Next hop echo failed.','Check neighbour resolution and router link.','gateway arp routes','Medium')
    small,large=['df:'+str(n) for n in (c['sizes'][0],c['sizes'][-1])]
    if ok(small) and bad(large) and row(large).get('loss')==100:
        add('Path MTU','Small DF packets passed and large ones failed.','Compare transit MTUs and fragmentation-needed ICMP. Repeat to exclude loss.',small+' '+large+' tracepath capture','High' if pkt.get('frag_needed') else 'Medium')
    if loss and loss<100:
        add('Packet loss',f"{loss}% echo loss across {ping['sent']} requests.",'Repeat a longer sample and check queue drops.','ping gateway trace','Medium')
    if ping.get('avg',0)>c['latency_ms'] or ping.get('mdev',0)>c['variation_ms']:
        add('Latency','Mean or RTT deviation exceeds policy.','Compare gateway timing, host load and queueing.','ping gateway','Medium')
    if not out:
        gaps=[k for k,v in e.items() if v['state']!='pass']
        if gaps or not any(ok(k) for k in ('ping','tcp','primary')):
            add('Incomplete','Evidence is missing or ambiguous.','Review failed and skipped tests and dependencies.',' '.join(gaps),'Low')
        else:
            add('Healthy','Selected checks passed.','Retain this sample for comparison.','config ping tcp primary trace','High')
    for finding in out:
        limits=[]
        if ok('tcp') and not ok('ping') and 'ping' in e:
            limits.append('HTTP worked, ruling out a total outage during this sample.')
        if ok('primary') and bad('resolver_check'):
            limits.append('Direct DNS succeeded. An override can still resolve correctly.')
        if ok('dns_ping') and bad('primary'):
            limits.append('DNS1 answered echo, weakening the host-down hypothesis.')
        if ok('ping') and bad('tcp'):
            limits.append('Echo worked, which argues against loss of all IP connectivity.')
        finding['counterevidence']=limits
    return out
