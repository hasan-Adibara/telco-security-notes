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
comm -13 allowed.txt observed_gts.txt # peers live but unpolicied
```

Every line in that comm output is a counterparty the network trusts and the policy has never evaluated, which is the entire telco threat model compressed into one diff.

## The three-plane rule

The model that organizes the whole engagement is what I call the three-plane rule: every state-changing operation against subscriber state exists on three protocol planes -- MAP for the 2G/3G legacy path, Diameter for the 4G path, and HTTP/2-based service-based interfaces for 5G cores -- and hardening one plane hardens none of the others, because the planes terminate on different network functions that share subscriber state but not policy. The rule explains the most reliable failure pattern I find: an operator passes an SS7 audit, then fails the Diameter one, then a 5G assessment finds the SBA NRF accepting inter-plmn access tokens with no slice scoping -- three planes, one subscriber database, three separately-funded hardening projects of which two never ran.

## Signaling firewalls drift with the commercial calendar

The firewall mechanics are policy evaluation over opcodes, IEs, and addresses: allow UpdateLocation only from the roaming partner owning the IMSI range, strip malicious MAP-MA addressing and unexpected global titles, rate-limit SRI-SM against location tracking and SMS interception, and classify probing per the CAT1/CAT2 categories operators use to grade reconnaissance. Every assessment I have worked found the same drift: HNRT (home network routing translator) rules missing for partners who signed agreements after the firewall was commissioned; CAT2-class probing permitted from "trusted" hub addresses even though the hub serves dozens of downstream operators on one GT; and one of two interconnects carrying no CAT1 filtering at all because the roaming team added the link without security.

## Home routing is the control I test hardest

If the HLR/HSS accepts subscriber-affecting operations for your own IMSIs from foreign addresses -- even addresses that pass network-layer checks -- an attacker with one roaming agreement can register a fraudulent IMSI/VLR pair and receive your subscribers' SMS, including OTPs. The counter, per FS.11, is home network routing: every message concerning a home subscriber is validated against the subscriber database, and any UpdateLocation or SRI for a home IMSI originating outside your PLMN is dropped or challenged. In practice I find home routing enabled for SMS but not for USSD, or enforced on the MAP path but not on the Diameter IDR the LTE path exposes, or applied per-interconnect when the attacker only needs one that slipped. The test is deliberately boring: for each protocol family, originate a subscriber-affecting operation against a home IMSI from an interconnect address and record whether it was dropped, challenged, or executed.

## Forks in the road on an interconnect engagement

The scoping and execution forks here are consequential, because mistakes in this domain are regulatory events, not just technical ones. Fork one: which counterparty do you test from? The tempting option is the biggest roaming partner, because it is the most "realistic" adversary. Wrong turn: the big partner has contractual protections and a relationship that turns your test into a diplomatic incident if anything leaks; the compromise vector that matters is the weak tail -- the small aggregator whose hub aggregates dozens of sub-operators under one GT. The right first position is the hub-class counterparty, tested with written consent from both the client and, where the RoU requires it, the hub operator. Fork two: which IMSI do you point the test at? The tempting option is a real test subscriber from the client's lab pool. Wrong turn if the pool is reused anywhere in production -- a fraudulent UpdateLocation against a subscriber who is simultaneously receiving real OTPs converts a security test into an outage with evidence. Fork three: how far do you take a positive result -- a fraudulent VLR registration that succeeds? The tempting option is to receive the SMS to prove interception end-to-end. Wrong turn: reading a real OTP addressed to a real subscriber is exactly the act the regulation prohibits, and it is unnecessary -- the drop/challenge/execute classification of the operation plus the delivery attempt against the synthetic IMSI proves the control failed without touching subscriber content.

## The database-access boundary reframes everything

The deepest lesson of telco work: the operator-to-operator edge is not a network boundary, it is a database-access boundary. Each counterparty can execute specific state-changing operations against your subscriber records -- that is an authorization model, and it should be governed like IAM, not like a firewall. Patching the signaling firewall is access-control maintenance; a roaming agreement change is a provisioning event for a privileged account; a compromised roaming hub anywhere in the IPX chain is functionally a service account in your core with subscriber-write privileges.

## Mapping the interconnect is the assessment

This is the domain where the security team's map is most often simply wrong. Signaling paths accrete: a legacy 2G/3G STP link kept for one MVNO, a Diameter connection a partner only uses for balance inquiry, a national interconnect an interworking function silently forwards into the international plane. Ask three teams where MAP messages can enter the network and you will get three answers; the test will find a fourth. Until you can enumerate every external signaling peer, the protocol family it speaks, the opcodes you accept from it, and the date of the last policy review, you are defending a network nobody has drawn.

## Attack economics favor the single position

A single interconnect position -- rented, or obtained by becoming a small operator or aggregator -- buys reach to millions of subscribers across every network that trusts the chain. One roaming agreement against a hub serving 200 downstream operators converts a single contract into 200 trust relationships a firewall policy per-GT cannot distinguish. That asymmetry is why location tracking and SMS interception remained commercially available for years.

| Operation | Attacker outcome | Primary control | Field-test signal |
|---|---|---|---|
| MAP-UPDATE-LOCATION (opCode 2) | SMS/OTP interception via fraudulent VLR | Home routing + IMSI-range ACL | drop counters on home IMSIs |
| MAP-SEND-AUTHENTICATION-INFO (56) | Auth vector harvesting for relay | Home routing, vector-rate limits | AIR/SAI volume per foreign GT |
| SRI-SM abuse | Silent location tracking | SRI rate limits, GT validation | SRI-SM ratio vs. delivery |
| Diameter IDR/IDA (316) | Subscriber-data read/write over S6a | FS.11 clause 6 command filter | IDR from non-mate PLMN |
| ATI/ATSI tracing | Covert surveillance activation | Opcodes never allowed cross-border | any ATI = incident |
| PurgeUE | Attach interference, cache games | command allowlist per PLMN | PurgeUE volume anomalies |

## Cost accounting: how loud is signaling testing

Signaling probes are among the loudest tests in the entire offensive portfolio, and the noise ledger should shape the whole test plan. Every probe from a foreign GT is classified, counted, and in a mature operator fed to CAT1/CAT2 monitoring -- a sweep of GT discovery probes generates exactly the traffic pattern the operator's own anti-fraud tools exist to flag. The loudness gradient matters: passive capture at your own interconnect points costs zero on the counterparty side and should be the first day of every engagement. CAT1 reconnaissance-class probes (GT sweeps, map version queries) are visible and expected under a disclosed test window. The loudest operations on the board are the subscriber-affecting ones -- a fraudulent UpdateLocation is a state change in the HLR that creates a support-visible artifact, and an SAI flood trips vector-rate alarms. The discipline that keeps this professional: pre-agree the test GT and test IMSI with the client's fraud team and reconcile every probe in the wrap-up report.

## Defender telemetry -- what remains observable when signaling abuse succeeds

The protocol will not authenticate the attacker for you, so the telemetry that matters lives around it. What I actually build detections on: signaling firewall drop logs aggregated per foreign GT with a baseline per counterparty -- a GT that suddenly starts probing CAT2 patterns after months of silence is reconnaissance in progress; home-routing rejection counters -- any increase in UpdateLocation/SRI rejections for home IMSIs is a live interception attempt; authentication vector consumption per subscriber against a rate baseline (vector farming shows as SAI bursts). The honey element that catches what rules miss: a monitored synthetic IMSI that never roams -- any authentication, location update, or SRI against it from outside is signal with a zero false-positive rate, because no legitimate network has a business reason to touch a subscriber that never attached.

One honest observation from most of the operator assessments I have been part of: the single most productive artifact was not an exploit but the three-way diff -- counterparty inventory versus firewall policy versus live capture. The exploitable gaps were almost always the entries that existed in the capture but in nobody's documentation, because undocumented trust is trust that nobody is watching.

## Failure modes and how they announce themselves

Failure one: the capture shows nothing -- no M3UA, no SCTP. Before concluding the interconnect is quiet, check the physical layer habits: SCTP checksum offload on the capture host produces packets wireshark flags as bad-FCS and drops unless the checksum validation is disabled. Right recovery: verify with a known-live control -- capture during a subscriber attach test, or compare interface byte counters against the STP's own. Failure two: the home-routing test "passes" because every probe was challenged -- but the challenge response is not enforcement, it is a request for further information that some firewalls emit before allowing the operation onward. The tell is a challenge counter incrementing while the subscriber state still changes. Wrong recovery: report the control as working because responses came back. Right recovery: verify state change on the HLR side (did the subscriber's VLR number move?) rather than trusting the interconnect's own opinion of the transaction. Failure three: the Diameter test plane answers nothing -- most S6a interconnects are diameter-aware load balancers that will not route test AVPs from an unknown origin host. The wrong recovery is declaring the plane closed; the right one is originating with the realm and host identity of an authorized peer in the test window, agreed with the counterparty. Failure four, the political one: mid-test, the roaming team calls -- a partner reported probing from your test GT. That is not a failure of the test; it is the partner's monitoring working. The wrong recovery is going dark mid-campaign and leaving the client's fraud team with an unexplained half-pattern; the right one is the pre-agreed communication line to the counterparty through the client, which is why the test window paperwork lists the counterparties, not just the client.

## Steel-manning the defense: the strongest interconnect defense, then the bypass evolution

State the defense better than the DEA vendors do. A modern interconnect stack is genuinely capable: FS.11 category filtering at every edge, edge agents on both MAP and S6a planes, home-routing validation against the HLR, IMSI-range ACLs. Against the 2014 catalogue -- naked UpdateLocation from a random GT, unfiltered SAI harvesting -- this stack simply refuses.

The bypass evolution, in the order it ran. Round one: raw unauthorized operations from foreign GTs -- answered by category firewalls. Round two: origin laundering through transit closure -- a message arrives from a legitimate hub two relationships away, indistinguishable from its honest traffic; behavioral baselining became the countermeasure. Round three: riding legitimate shapes -- a roaming partner genuinely needs UpdateLocation sometimes Round four, current: multi-plane divergence -- the MAP plane is hardened, the Diameter plane partially, and the 5G SBA plane (NRF-accessible tokens, inter-PLMN HTTP/2) is running the 2014 playbook untouched because the subscriber database is shared and the policy is not. Where does the defense genuinely hold? On the plane, message class, and origin combinations the policy explicitly covers. Where it fails: on the plane nobody funded --

## A full walk-through: one MAP-UPDATE-LOCATION, from GT to HLR

Follow a single artifact: a fraudulent UpdateLocation for home IMSI X arriving at the operator's STP from a foreign GT.

1. Ingress, "IPX -> STP": the message arrives over M3UA/SCTP 2905 carrying SCCP calling GT, called GT, and a TCAP component wrapping MAP opCode 2.
2. Firewall evaluation, "STP -> policy decision": the signaling firewall matches calling GT against the rulebase; an unknown or CAT1-restricted GT dies here with only a drop counter as witness.
3. Home-routing check, "policy -> HLR validation": the firewall or STP queries whether the target IMSI is a home subscriber and whether the operation's origin may affect it; with home routing enabled and origin outside the PLMN, this is the kill point.
4. HLR processing, "validated -> state change": the HLR accepts the UpdateLocation and overwrites the subscriber's VLR number with the attacker's -- a subscriber-state write by a foreign principal.
5. Effect propagation, "state change -> delivery behavior": inbound MT-SMS for the subscriber now routes to the fraudulent VLR, and the next OTP the bank sends enters the attacker's path.
6. The defender's sight, "state change -> counters": the only records are the firewall's accept log and the HLR's transaction -- no alert fires unless home-routing rejections, per-GT baselines, or the synthetic IMSI trip.

## The same weakness, three tiers of attacker

A script kiddie with a rented SS7 gateway sweeps GT ranges and fires UpdateLocation at random MSISDNs.

An organized intrusion set leases one hub-class position, selects a subscriber set of dozens (the OTP shape), paces queries to match the hub's normal diurnal profile. Defenders see a baseline drift at best --.

The advanced actor does not touch the signaling planes they know are watched: they enter via the unfunded plane: an S6a interconnect with weaker policy, or 5G SBA where inter-PLMN token checks are immature -- or they re-provision subscriber data once and wait. Prediction: tier one generates drop-counter noise, tier two generates baseline drift, tier three generates a subscriber record that changed once and never again -- the honey IMSI is the only detector I fully trust against it.

## A detection rule for the interception shape

The home-routing rejection rule I consider the minimum viable signaling detection, in SPL over normalized firewall records:

```spl
index=signaling firewall_action=reject
 operation IN ("updateLocation","sendRoutingInfoForSM","insertSubscriberData")
| stats count by foreign_gt, operation, dest_plmn, _time
| where dest_plmn = "43211"
| eventstats avg(count) as base stdev(count) as sd by foreign_gt, operation
| where count > base + (3 * sd) OR count > 0 AND operation="insertSubscriberData"
| eval verdict = "home-IMSI operation rejected from foreign origin"
```

The false-positive budget: legitimate partner churn creates the volume baseline's natural variance, and the 3-sigma threshold absorbs it. The near-zero-FP arm is InsertSubscriberData: no legitimate foreign-origin subscriber-data write against a home IMSI exists in any roaming agreement, so one event is a finding. I accept the churn noise as the price of catching pre-positioning.

## What I would hunt next

Three adjacent surfaces.. Second, the GTP-C plane: the Packet GW-facing update paths carry their own fraudulent-bearer primitives and get audited far less than MAP and Diameter. Third, MVNO and aggregator upstreams:. The instinct to generalize: every generation of mobile core adds a plane, shares the subscriber database, and inherits none of the previous plane's policy; the hunt is for the plane where the money and the monitoring have not met yet.

In mobile core security, the interconnect is a privileged API shared with hundreds of counterparties you did not choose -- govern it like identity and access management, not like a firewall, or the weakest operator on the planet becomes your weakest link.

## Proof of concept

`v5-poc/telco-security-notes-poc.py` is the three-way diff: it merges counterparty inventory, signaling-firewall policy, and an observed-capture CSV, then grades the merged picture -- peers live but absent from the policy, subscriber-affecting opcodes (MAP UpdateLocation/SAI/InsertSubscriberData, Diameter IDR/PurgeUE) accepted from foreign GTs, tracing activations, and honey-IMSI touches. The diff core:

```
live = {r["calling_gt"].strip() for r in capture}
for gt in sorted(live - pol_gts):
    findings.append(("HIGH", "undocumented-trust",
        "GT %s observed live but absent from firewall policy" % gt))
```

Expected output from `--selftest`: `[CRIT][subscriber-affecting] MAP opCode 2 (UPDATE_LOCATION) accepted from foreign GT 88109999 -- home-routing gap`, `[CRIT][tracing-activation] MAP opCode 74 (ATI) from GT 88101234`, `[CRIT][honey-imsi] touch on synthetic IMSI 999990000000009 from GT 88105678`, and `[HIGH][policy-drift] GT 88105678 observed live but absent from firewall policy`.

## The lab

`v5-lab/telco-security-notes-lab.yml` runs the audit in a python:3.11-slim container against the built-in fixtures (`--selftest`). Feed it your own authorized capture/policy/inventory CSVs for a read-only audit; no signaling traffic is generated and no sockets are opened.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## What breaks eventually

### The scale wall
Framework mapping (NESAS, GSMA FS, 3GPP 33-series) is the shared vocabulary; the senior surface is *where the frameworks go silent* — the OSS/BSS estate, the vendor remote-access arrangements, the insider-trust model of the NOC, and the commercial systems (fraud, CRM, provisioning) that sit outside the telecom security framework but inside the attacker's path. At scale the senior review connects the framework's control plane to the estate's actual administrative reality.

### The harder version
Two disciplines past mapping: *framework-to-attack-path translation* — every NESAS/FS control mapped to the concrete adversary procedure it forecloses, so the compliance program can be prioritized by real attacker value rather than clause order; and *the vendor question treated as first-class* (remote-access paths, the support accounts that outlive projects, the patch-trust model — vendor compromise is a telecom estate's most likely initial access, and the frameworks say less about it than they should). The advanced artifact is the risk register the CISO can defend to both the regulator and the board.

### Where this connects
The domain specifics live in the sibling repos (core segmentation, LTE, 5G, interconnect, roaming); the governance translation pairs with `nist-csf-mapping-playbook` and `iso27001-implementation-notes`; the administrative-trust audit connects to `iam-least-privilege-playbook`.
