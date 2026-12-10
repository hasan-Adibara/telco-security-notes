# Telco security notes: the interconnect is a privileged API, and you are sharing it with strangers

Somewhere on your interconnect, right now, a global title you have never evaluated may be asking your HLR for authentication vectors. That is not paranoia; it is the founding defect of mobile signaling: SS7 was built as a closed club of state carriers who trusted each other by treaty, and every retrofit since -- Diameter, GTP-C firewalls, roaming hubs, the GSMA FS series -- has been an attempt to bolt authentication onto a network whose design never anticipated a hostile member. The thesis I take into every telco engagement: your signaling perimeter is exactly as strong as the least secure operator your roaming agreements allow to reach you, and there are hundreds of them, most of which you have never evaluated. What follows is the analysis I use to work that surface at the wire level, the firewall level, and the subscriber-database level.

## The interconnect on the wire: which operations actually matter

Any counterparty reachable via GRX/IPX roaming or direct international signaling can originate MAP over SS7 (TCAP/MAP carried over SCCP on SIGTRAN, M3UA on SCTP port 2905 typically) and Diameter over S6a/S6d toward your network. On the MAP side the operations that decide engagements are specific: MAP-SEND-AUTHENTICATION-INFO (opCode 56) pulls authentication vectors for a subscriber, MAP-UPDATE-LOCATION (opCode 2) reroutes a subscriber's profile to an attacker-chosen VLR, MAP-PROVIDE-SUBSCRIBER-INFO, MAP-INSERT-SUBSCRIBER-DATA, and the ATI/ATSI tracing activations. On the Diameter side S6a mirrors the same moves with different message names -- AIR/AIA for authentication vectors, ULR/ULA for update location, IDR/IDA for subscriber-data manipulation, PurgeUE for cache eviction. GSMA FS.11 clause 6 enumerates exactly which commands and Information Elements are legitimate across the interconnect and which must be filtered; the closest thing the industry has to a real standard, and it is guidance, not enforcement:

```
tshark -i eth0 -Y "sccp && m3ua" -T fields \
  -e sccp.calling_gt -e sccp.called_gt -e gsm_map.opcode \
  -e gsm_map.invoke.operationCode -e diameter.cmd.code
```

That one-liner is most of an interconnect audit's first hour: which global titles talk to you, which operations they invoke, and whether the answer matches what your firewall policy claims. A capture that shows MAP-UPDATE-LOCATION arriving from a GT your rulebase has never heard of is not a finding yet -- it is proof that the map everyone defends is not the network that exists.

```
# export active interconnect policy and diff against live peers
show signaling-firewall policy | grep -E "GT|opcode|action" > policy.txt
awk '{print $2, $4}' policy.txt | sort -u > allowed.txt
comm -13 allowed.txt observed_gts.txt   # peers live but unpolicied
```

Every line in that comm output is a counterparty the network trusts and the policy has never evaluated, which is the entire telco threat model compressed into one diff.

## The three-plane rule

The model that organizes the whole engagement is what I call the three-plane rule: every state-changing operation against subscriber state exists on three protocol planes -- MAP for the 2G/3G legacy path, Diameter for the 4G path, and HTTP/2-based service-based interfaces for 5G cores -- and hardening one plane hardens none of the others, because the planes terminate on different network functions that share subscriber state but not policy. The rule explains the most reliable failure pattern I find: an operator passes an SS7 audit, then fails the Diameter one, then a 5G assessment finds the SBA NRF accepting inter-plmn access tokens with no slice scoping -- three planes, one subscriber database, three separately-funded hardening projects of which two never ran. When I scope a telco assessment, I refuse to price one plane: the minimum honest scope is the same test matrix executed three times, once per plane, because the attacker's unit of account is the subscriber record and the subscriber does not know which plane the request arrived on. The rule also gives the report its structure -- findings grouped by plane, with a final column showing which subscriber operation each plane exposes, so the client can finally see that the thing they defended three times is one thing.

## Signaling firewalls drift with the commercial calendar

The firewall mechanics are policy evaluation over opcodes, IEs, and addresses: allow UpdateLocation only from the roaming partner owning the IMSI range, strip malicious MAP-MA addressing and unexpected global titles, rate-limit SRI-SM against location tracking and SMS interception, and classify probing per the CAT1/CAT2 categories operators use to grade reconnaissance. Every assessment I have worked found the same drift: HNRT (home network routing translator) rules missing for partners who signed agreements after the firewall was commissioned; CAT2-class probing permitted from "trusted" hub addresses even though the hub serves dozens of downstream operators on one GT; one of two interconnects carrying no CAT1 filtering at all because the roaming team added the link without security; and monitoring that logs dropped messages nobody reads. A rulebase is a living agreement with every counterparty, and it drifts the moment commercial teams move faster than security teams -- which is always. So what is the firewall actually enforcing? The uncomfortable conclusion: it does not enforce your security policy, it enforces the last policy review, and the interval between reviews is measured in exactly the months an attacker needs.

## Home routing is the control I test hardest

If the HLR/HSS accepts subscriber-affecting operations for your own IMSIs from foreign addresses -- even addresses that pass network-layer checks -- an attacker with one roaming agreement can register a fraudulent IMSI/VLR pair and receive your subscribers' SMS, including password resets and OTPs. The counter, per FS.11, is home network routing: every message concerning a home subscriber is validated against the subscriber database, and any UpdateLocation or SRI for a home IMSI originating outside your PLMN is dropped or challenged. In practice I find home routing enabled for SMS but not for USSD, or enforced on the MAP path but not on the Diameter IDR the LTE path exposes, or applied per-interconnect when the attacker only needs one that slipped. The test is deliberately boring: for each protocol family, originate a subscriber-affecting operation against a home IMSI from an interconnect address and record whether it was dropped, challenged, or executed.

## The operator decision path on an interconnect engagement

The scoping and execution forks here are consequential, because mistakes in this domain are regulatory events, not just technical ones. Fork one: which counterparty do you test from? The tempting option is the biggest roaming partner, because it is the most "realistic" adversary. Wrong turn: the big partner has contractual protections and a relationship that turns your test into a diplomatic incident if anything leaks; the compromise vector that matters is the weak tail -- the small aggregator whose hub aggregates dozens of sub-operators under one GT. The right first position is the hub-class counterparty, tested with written consent from both the client and, where the RoU requires it, the hub operator. Fork two: which IMSI do you point the test at? The tempting option is a real test subscriber from the client's lab pool. Wrong turn if the pool is reused anywhere in production -- a fraudulent UpdateLocation against a subscriber who is simultaneously receiving real OTPs converts a security test into an outage with evidence. Fork three: how far do you take a positive result -- a fraudulent VLR registration that succeeds? The tempting option is to receive the SMS to prove interception end-to-end. Wrong turn: reading a real OTP addressed to a real subscriber is exactly the act the regulation prohibits, and it is unnecessary -- the drop/challenge/execute classification of the operation plus the delivery attempt against the synthetic IMSI proves the control failed without touching subscriber content.

## The database-access boundary reframes everything

The deepest lesson of telco work: the operator-to-operator edge is not a network boundary, it is a database-access boundary. Each counterparty can execute specific state-changing operations against your subscriber records -- that is an authorization model, and it should be governed like IAM, not like a firewall. Patching the signaling firewall is access-control maintenance; a roaming agreement change is a provisioning event for a privileged account; a compromised roaming hub anywhere in the IPX chain is functionally a service account in your core with subscriber-write privileges. It also explains why operators who treat signaling security as a product purchase keep failing assessments: the counterparty list and the protocol mix all move under the appliance.

## Mapping the interconnect is the assessment

This is the domain where the security team's map is most often simply wrong. Signaling paths accrete: a legacy 2G/3G STP link kept for one MVNO, a Diameter connection a partner only uses for balance inquiry, a national interconnect an interworking function silently forwards into the international plane. Ask three teams where MAP messages can enter the network and you will get three answers; the test will find a fourth. Until you can enumerate every external signaling peer, the protocol family it speaks, the opcodes you accept from it, and the date of the last policy review, you are defending a network nobody has drawn.

## Attack economics favor the single position

A single interconnect position -- rented, or obtained by becoming a small operator or aggregator -- buys reach to millions of subscribers across every network that trusts the chain. Operator cost scales once: one roaming agreement against a hub serving 200 downstream operators converts a single contract into 200 trust relationships a firewall policy per-GT cannot distinguish. That asymmetry is why location tracking and SMS interception remained commercially available for years after FS.11 existed.

| Operation | Attacker outcome | Primary control | Field-test signal |
|---|---|---|---|
| MAP-UPDATE-LOCATION (opCode 2) | SMS/OTP interception via fraudulent VLR | Home routing + IMSI-range ACL | drop counters on home IMSIs |
| MAP-SEND-AUTHENTICATION-INFO (56) | Auth vector harvesting for relay | Home routing, vector-rate limits | AIR/SAI volume per foreign GT |
| SRI-SM abuse | Silent location tracking | SRI rate limits, GT validation | SRI-SM ratio vs. delivery |
| Diameter IDR/IDA (316) | Subscriber-data read/write over S6a | FS.11 clause 6 command filter | IDR from non-mate PLMN |
| ATI/ATSI tracing | Covert surveillance activation | Opcodes never allowed cross-border | any ATI = incident |
| PurgeUE | Attach interference, cache games | command allowlist per PLMN | PurgeUE volume anomalies |

## Cost accounting: how loud is signaling testing

Signaling probes are among the loudest tests in the entire offensive portfolio, and the noise ledger should shape the whole test plan. Every probe from a foreign GT is classified, counted, and in a mature operator fed to CAT1/CAT2 monitoring -- a sweep of GT discovery probes generates exactly the traffic pattern the operator's own anti-fraud tools exist to flag. The loudness gradient matters: passive capture at your own interconnect points costs zero on the counterparty side and should be the first day of every engagement. CAT1 reconnaissance-class probes (GT sweeps, map version queries) are visible and expected under a disclosed test window. The loudest operations on the board are the subscriber-affecting ones -- a fraudulent UpdateLocation is a state change in the HLR that creates a support-visible artifact, and an SAI flood trips vector-rate alarms. The discipline that keeps this professional: pre-agree the test GT and test IMSI with the client's fraud team so their monitors whitelist the campaign, and reconcile every probe in the wrap-up report.

## Defender telemetry -- what remains observable when signaling abuse succeeds

The protocol will not authenticate the attacker for you, so the telemetry that matters lives around it. What I actually build detections on: signaling firewall drop logs aggregated per foreign GT with a baseline per counterparty -- a GT that suddenly starts probing CAT2 patterns after months of silence is reconnaissance in progress; home-routing rejection counters -- any increase in UpdateLocation/SRI rejections for home IMSIs is a live interception attempt, and the drop list is your best lead list; authentication vector consumption per subscriber against a rate baseline (vector farming shows as SAI bursts). The honey element that catches what rules miss: a monitored synthetic IMSI that never roams -- any authentication, location update, or SRI against it from outside is signal with a zero false-positive rate, because no legitimate network has a business reason to touch a subscriber that never attached.

One honest observation from most of the operator assessments I have been part of: the single most productive artifact was not an exploit but the three-way diff -- counterparty inventory versus firewall policy versus live capture. The exploitable gaps were almost always the entries that existed in the capture but in nobody's documentation, because undocumented trust is trust that nobody is watching.

## Failure modes and how they announce themselves

Failure one: the capture shows nothing -- no M3UA, no SCTP. Before concluding the interconnect is quiet, check the physical layer habits: SCTP checksum offload on the capture host produces packets wireshark flags as bad-FCS and drops unless the checksum validation is disabled. Right recovery: verify with a known-live control -- capture during a subscriber attach test, or compare interface byte counters against the STP's own. Failure two: the home-routing test "passes" because every probe was challenged -- but the challenge response is not enforcement, it is a request for further information that some firewalls emit before allowing the operation onward. The tell is a challenge counter incrementing while the subscriber state still changes. Wrong recovery: report the control as working because responses came back. Right recovery: verify state change on the HLR side (did the subscriber's VLR number move?) rather than trusting the interconnect's own opinion of the transaction. Failure three: the Diameter test plane answers nothing -- most S6a interconnects are diameter-aware load balancers that will not route test AVPs from an unknown origin host. The wrong recovery is declaring the plane closed; the right one is originating with the realm and host identity of an authorized peer in the test window, agreed with the counterparty. Failure four, the political one: mid-test, the roaming team calls -- a partner reported probing from your test GT. That is not a failure of the test; it is the partner's monitoring working. The wrong recovery is going dark mid-campaign and leaving the client's fraud team with an unexplained half-pattern; the right one is the pre-agreed communication line to the counterparty through the client, which is why the test window paperwork lists the counterparties, not just the client.

In mobile core security, the interconnect is a privileged API shared with hundreds of counterparties you did not choose -- govern it like identity and access management, not like a firewall, or the weakest operator on the planet becomes your weakest link.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
