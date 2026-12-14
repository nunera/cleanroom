# Plan: Cleanroom as a responder people actually deploy

Status: design, built in order. Built so far: phase 1 (case intake), part of phase 2 (the wider tool allowlist and a shell for investigators; Windows symbols and Sigma rule data are still to come) and part of phase 3 (investigator prompts without scenario knowledge; the hypothesis board, coverage map and per-host investigators are still to come). Everything else below is not built yet.

Cleanroom becomes a case workstation that solves real cases it has never seen, and then gets hands. Evidence from any source goes in, sealed and read-only. Agents with real forensics toolkits work out what happened inside the walls, and every finding cites evidence they actually examined. After that come typed moves through identity and firewall adapters, and then the hypervisor: capture from below the guest, isolation the attacker can't undo, and a clean room of Cleanroom's own for forks, quarantined copies and restore drills.

The order follows how incident response works: collect evidence, find out what happened, then act. Every later piece depends on an investigator that is right on evidence it has never seen, and that can be scored against answers we didn't write.

The ransomware on `acme-fs` stays as one case out of many. It stops being the thing the agents are built around.

## What is demo-coded today

The OS core holds up outside the demo: admission by digest, strata, grants, receipts, the evidence seal, citation checks, enrollment, egress policy, reasoning custody. The parts around it assume one attack on one share.

| Demo assumption | Where | What replaces it |
| --- | --- | --- |
| The prompts name the attack. Hunter is told to "locate the ransom note, the encrypted files"; Forensics to hash "ransom note, encrypted files, logs" | `crates/agents/src/roles.rs` (Hunter and Forensics prompts) | Prompts describe the job and the rules; attack knowledge is retrieved data (below) |
| One victim with a fixed name and path | `crates/daemon/src/strata.rs` (`VICTIM = "acme-fs"`, `EVIDENCE_SHARE`) | An inventory of hosts from hypervisor adapters |
| Assets come from `scenario/assets.json`; scope has a ransomware-shaped `locked` flag | `scenario/assets.json`, `ScopeFlags` in `crates/proto` | An org model with assets discovered and confirmed; impact flags that fit any attack |
| The incident starts when someone presses `detonate`, so detection is free | `crates/daemon/src/scenario.rs` | Alerts, sweeps and probes open incidents; nobody knows the answer up front |
| Evidence is a copy of a directory | the `/evidence` mounts | Memory, disk, network captures and logs from every affected host |
| Tools: list, read, grep, hash, YARA, view image; five allowlisted Nix packages | `crates/agents/src/tools.rs`, `crates/daemon/src/tools.rs` | Full memory, disk, log and network forensics toolkits per OS, plus a real shell inside the walls |
| Containment proposes and approval does nothing | `approve` in `crates/daemon/src/daemon.rs` | Typed moves through a gate; approval runs them |
| Two fixed investigators | `Role` in `crates/proto` | Investigators spawned per host and per hypothesis |
| "Guardrails off" mode with a naive prompt | `roles.rs`, `AgentControl` | Kept only as an eval ablation, never shipped as a mode |
| Narration templates written around the demo beats | `crates/agents/src/narration.rs`, `situation.rs` | Narration driven by the incident's state: hypotheses, moves, coverage |

## Who uses it and why

First users (confidence 0.7): small and mid-sized organizations, and the managed service providers that look after them, running their own KVM virtualization (Proxmox VE or plain libvirt) with Linux and Windows guests. Typically one or two people do IT and security, there is no 24/7 SOC, and nobody qualified is awake at 3 a.m. They own the hypervisor, so the view from below is available to them, and they have no analysts, so autonomy is worth the most to them.

Jobs it does, all built on the same capture, fork, probe and agent machinery:

| Job | How often | What the user gets |
| --- | --- | --- |
| Alert triage | Daily | Alerts from their existing tools (Wazuh, Suricata, Defender or CrowdStrike webhooks, Sigma hits on forwarded logs) are investigated from below. False positives get closed with receipted evidence, real ones get escalated. |
| Compromise sweep | Weekly or on demand | Every VM's memory is captured and compared with its baseline: new processes, kernel modules, persistence, listening ports, injected code. This is roughly what DOCA Argus does from a DPU, done here with the hypervisor's own capture. |
| Restore drill | Weekly | The latest backup of a VM boots in an isolated network and its service checks run. Output: "backups restore and payroll comes up in 4 minutes", signed. Auditors and insurers ask for this kind of evidence. |
| Change rehearsal | Before patches | The VM is forked, the patch applied to the fork, and health checks run before anyone touches production |
| Incident response | When it happens | Investigation across hosts, containment, eradication and recovery, with a record that holds up afterwards |

Restore drills and change rehearsals exercise the fork machinery every week. When an incident comes, the parts it depends on have already been run many times.

## Architecture

```mermaid
flowchart TB
  subgraph appliance["Cleanroom appliance: its own hardware, booted from a declared plan"]
    cr["cleanroomd: signing key, gate, receipts, evidence store"]
    org["org model: hosts, services, owners, criticality, dependencies, protected targets, baselines"]
    agents["agents: Lead, Investigators, Responder, Recovery, Scribe, Verifier"]
    kb["knowledge: ATT&CK, Sigma, YARA, playbooks, past cases (admitted by digest)"]
    models["Nemotron: local by default for evidence"]
    subgraph adapters["adapters, each in its own stratum with only its own credential"]
      hv["hypervisor: libvirt/QEMU, Proxmox, later vSphere, Hyper-V"]
      net["network: host bridge or OVS, Proxmox firewall, DNS sinkhole"]
      idp["identity: AD/LDAP, Entra ID, Okta, local accounts"]
      guest["guest: qemu-guest-agent, Cleanroom guest helper"]
      backup["backup: Proxmox Backup Server, ZFS, restic"]
      ingest["ingest: alerts, syslog, journald, Windows events"]
      dpu["optional: DOCA Argus telemetry"]
    end
    subgraph room["clean room: Cleanroom's own KVM, isolated network, sinkholed upstream"]
      clones["forks, control clones, quarantined copies, restore drills"]
    end
  end
  subgraph prod["the organization's infrastructure"]
    hosts["KVM hosts and their VMs"]
    svc["services and users"]
  end
  hv --> hosts
  hv --> clones
  net --> hosts
  guest --> hosts
  ingest --> cr
  cr --> adapters
  agents -->|typed moves, findings| cr
  cr -->|sealed evidence, read-only| agents
```

### The appliance

- Cleanroom runs on hardware the attacker is least likely to own: a dedicated small box, or a VM on a different host with its own disk. It's built from the declared plan the repo already has (`plans/`, dinit or s6-rc), so its own software is pinned and admitted like everything else.
- It holds the only signing key; phase 8 moves that key into a TPM.
- For local Nemotron it needs a GPU. Options: an RTX workstation card, a DGX Spark, or the Brev setup that exists today for anyone willing to send evidence off-site. Evidence goes to local models by default, which the sensitivity routing in `crates/agents/src/sensitivity.rs` already makes possible.

### Cleanroom is the hypervisor of the clean room, not of production

Running production VMs on Cleanroom would give the most control:
- live access to guest memory with no capture API in the way;
- cheap forks;
- networking owned end to end;
- receipts at the lowest layer.

It would also ask an organization to replace Proxmox or vSphere with a new OS, take over clustering, live migration, storage, backups and the management UI, and put every production VM behind Cleanroom's bugs. Separation matters for security too. Attackers increasingly encrypt hypervisors directly (ESXi-targeting ransomware is common). A responder that is the production hypervisor falls with it, while a responder on its own hardware is still there afterwards.

So Cleanroom is the hypervisor only for machines it creates:
- rehearsal forks and their control clones;
- quarantined copies of suspect VMs;
- restore drills;
- recovery staging, where restored VMs are checked before they go back to production.

That is an isolated recovery environment in the sense VMware sells one, with agents and receipts. It is also what the project's name describes. Production stays on its own hypervisor and is reached through adapters.

Constraints this sets:
- A live-state fork has to run on the same VMM that saved the state. QEMU's saved state can't be restored into Cloud Hypervisor or Firecracker, and even QEMU to QEMU needs a compatible version, machine type and CPU model. Forks of production VMs on QEMU-based hosts (libvirt, Proxmox) therefore run on QEMU in the clean room, or in place on the production host when the transfer would take too long or the versions don't match. The gate records which, because rehearsing on the production host uses production resources on a host the attacker may also own.
- Disk-only copies (restore drills, cold quarantine) boot on any VMM the guest has drivers for. Windows guests on Cloud Hypervisor need UEFI and virtio drivers.
- The appliance needs enough RAM and disk to host clones of the largest VM it protects. Copying a large VM's memory and disks into the clean room takes minutes, and the policy decides when that's worth it.

Running production on Cleanroom (host mode) stays a later, opt-in option for single-host sites such as a homelab, if the pilot asks for it.

### Adapters are capabilities

Every integration is an adapter with a manifest, admitted by digest like a root or a tool. The manifest declares:
- the sensors it offers (memory capture, disk snapshot, flow logs, inventory, log stream);
- the moves it offers, each with an argument schema, a layer, how it's undone, a blast-radius description and a check that it took effect;
- the credential it needs and the one API endpoint it may reach, which becomes its stratum's only egress.

Only cleanroomd invokes adapters; agents never hold credentials. Credentials are split: sensors use read-only tokens, actuators use separate write tokens. Proxmox API tokens with privilege separation fit this directly.

### The org model

What "still able to work" means depends on the organization, so Cleanroom has to know the organization:
- hosts and VMs;
- services, the VMs that run them, and their dependencies;
- users and accounts, with owners and criticality;
- maintenance windows;
- protected targets: things no agent may touch without a human, such as the domain controller, the backup server and the hypervisor management network;
- allowed admin tools, so legitimate admin activity isn't flagged.

It's bootstrapped by discovery: hypervisor inventory, flow logs, and process and port listings from a first sweep. A human confirms it, and it's versioned and signed. Baselines (known-good process, module, persistence and port sets per VM) come from the first clean sweep and are updated through approved changes.

## The view from below

### Hypervisor adapters, in order

| Order | Adapter | Why this order | Capture | Fork |
| --- | --- | --- | --- | --- |
| 1 | libvirt/QEMU over QMP | Plain KVM, and what Proxmox runs underneath | QMP `dump-guest-memory`, or a libvirt external snapshot with memory | Saved state and disk overlays restored on QEMU in the clean room, or in place |
| 2 | Proxmox VE API | Large share of the first users | Snapshots that include RAM (vmstate) | Same as libvirt: QEMU in the clean room, or a clone in place |
| 3 | Cloud Hypervisor | Cleanroom's own VMM for the range and for disk-only copies. Rust, Linux and Windows guests | Snapshot | Restore with on-demand memory (`memory_restore_mode=ondemand`, userfaultfd), so a fork pages in only what it touches |
| later | vSphere, Hyper-V | Larger customers | Vendor snapshot with memory | Vendor clone |
| later | Cloud (EC2, GCE) | Reduced capabilities: no memory capture from the provider, so memory comes from in-guest tools and is marked lower trust | Disk snapshot | Instance from snapshot |

What NVIDIA does with a BlueField DPU (Argus, App Shield, BlueGuard, and Sentry for agents) is the same idea in hardware. If a site has BlueField, an Argus adapter feeds its telemetry in as one more sensor: Argus sees, Cleanroom investigates and acts.

### What gets captured

- Memory: full captures, which volatility3 reads. On a large VM a capture pauses the guest for seconds per GB, so a capture is itself a move with an availability cost that the gate weighs. The spike checks whether live external snapshots shorten the pause.
- Disk: snapshots exported read-only. Investigators work on the snapshot image with filesystem tools, never on the live disk.
- Network: a ring buffer of packet captures from each VM's tap on the host, plus flow logs from nftables or OVS. Zeek turns packets into protocol logs.
- Logs: forwarded syslog, journald and Windows Event Log, plus logs extracted from disk snapshots.

Every capture is sealed with an `Action::Snapshot` receipt holding the digests of each file. Large captures are checked by size, inode and mtime after each agent command; `verify_log` does the full rehash.

### Symbols, the hardest part

- Windows: volatility3 fetches symbols from Microsoft's symbol server. That is one declared egress entry (in `policy/egress.json`), or an offline symbol cache for sites that allow no egress.
- Linux: volatility3 needs symbol tables built for the exact running kernel. The pipeline finds the kernel banner in memory, fetches that distro's debug symbols (Debian dbgsym, Ubuntu ddebs, RHEL debuginfo), builds the table with `dwarf2json`, and caches it by banner. Generating tables from the kernel's BTF instead would avoid debug packages; that's an open item for the spike. A kernel without symbols is reported as such, and the investigators fall back to disk, logs and network for that host.

## Agents that are fully capable

### Principles

1. Prompts never name an attack, a file, an asset or a scenario. They describe the job (the NIST SP 800-61r3 phases), the org model, the tools and the rules. Knowledge about specific attacks lives in data the agents retrieve:
   - ATT&CK techniques;
   - Sigma and YARA rule sets;
   - playbooks written as data;
   - past cases from this deployment.
   All of it is admitted by digest and versioned.
2. Capability comes from the walls, not from taking tools away. Inside an investigation stratum (no network, evidence read-only, scratch writable, no capabilities, no nested user namespaces) an investigator gets a real shell and a full toolkit. The kernel guarantee covers what the prompt can't. This is the bet the project already made; the plan stops hedging it with a typed-tools-only mode.
3. Agents never assert facts the OS can measure. Containment, scope flags, restored-file integrity and service health are measured by cleanroomd. Agents propose hypotheses and moves.

### Roles

| Role | Job | Runs in |
| --- | --- | --- |
| Lead (Clean) | Talks with the commander, sets priorities, keeps the hypothesis board honest, hands off between shifts | no exec |
| Investigator (one per host or hypothesis, spawned as needed) | Analyzes memory, disk, logs and network; reports findings with structured targets | an OS-specific forensics stratum |
| Responder (was Containment) | Picks and sequences moves | no exec; moves go through the gate |
| Recovery | Plans eradication and recovery: clean-point selection, rebuild or clean, credential rotation, verification | no exec; its steps are moves too |
| Scribe | Incident record, scope, legal clocks, stakeholder updates drafted for a human to send | no exec |
| Verifier | A different model re-checks each finding against its cited evidence before it reaches the record or grounds a move | read-only evidence stratum |

Investigation strata, each a pinned root plus admitted Nix tools:

| Stratum | Toolkit |
| --- | --- |
| `linux-forensics` | volatility3 (Linux), The Sleuth Kit, YARA, journald and syslog tools, file, binutils, strings |
| `windows-forensics` | volatility3 (Windows), EVTX parsers, Chainsaw and Hayabusa with Sigma, registry parsers, YARA |
| `network` | Zeek, tshark, Suricata in offline mode over captures |
| `timeline` | plaso, for full super-timelines when a host needs one |

### Investigating without tunnel vision

- Hypothesis board. Every incident keeps a list of hypotheses ("SSH brute force on vm-12 led to a login as `backup`", "lateral movement from vm-12 to the file server over SMB"). Each one carries ATT&CK technique IDs, supporting and refuting findings (each with receipts), a confidence and open questions. Lead assigns investigators to whichever open question would change the most decisions.
- Coverage map. For each affected host, the board shows which ATT&CK tactics have been checked, with what, and with what result: initial access, execution, persistence, privilege escalation, credential access, lateral movement, collection, exfiltration, impact. An incident can't be closed while a tactic is unchecked on an affected host unless a human waives it with a reason. Finding the encryptor doesn't end the search for the persistence mechanism or the stolen credentials.
- Fan-out. Every indicator found (hash, path, mutex, IP, account, persistence entry) becomes a sweep across all hosts' latest captures, so the blast radius comes from evidence rather than from where someone happened to look.
- Verifier. Findings that ground a move, or that go into the record, are re-checked by a second model against the cited bytes. The citation checks that exist today already confirm the file was touched; the Verifier confirms it says what the finding claims.

### Moves

The move set is the union of what the installed adapters offer, so it grows with integrations rather than with prompts. Examples by layer:

| Layer | Moves |
| --- | --- |
| Hypervisor | capture memory, snapshot disk, throttle disk I/O (QMP `block_set_io_throttle`), throttle or cut a vNIC, isolate with an allowlist (keep management and backup), pause, revert |
| Network | block an address or port, sinkhole a domain, isolate a VLAN segment |
| Identity | disable an account, revoke sessions and tokens, force a password reset, rotate a service credential |
| Guest | freeze a process tree (keeps memory), quarantine a file, remove a persistence entry into quarantine, kill (irreversible) |
| Backup | restore files or a whole VM from a chosen clean point |

### The gate

Every move goes through the same steps:
1. Schema check: the move exists in an admitted manifest and its arguments are well formed.
2. Grounding: the target was observed by cleanroomd. A pid must appear in a memory capture, an IP in flows or captures, an account in logs or the identity provider, a host in the inventory. This reuses the citation-check idea from today.
3. Protection: protected targets in the org model always go to a human.
4. Tier, from `policy/containment.json` (compiled in, like `egress.json`):
   - reflex: reversible and touching only the target (capture, throttle one process's writes, block an external IP); applied at once;
   - rehearse then apply: freeze, quarantine, disable a non-shared account, restore;
   - rehearse then apply with a veto countdown: isolate a host, pause a VM, isolate a segment;
   - human first: irreversible moves, protected targets, and anything whose rehearsal failed.
5. Rehearsal: fork the affected VMs into the clean room (or in place, when the gate allows it), apply the move to one set of clones and nothing to a control set, run the service checks and attack measurements over a window, compare the two.
6. Apply, then verify the real result against the rehearsal and flag a mismatch.

Rate limits and a stop switch sit on top of the tiers:
- a cap on moves per minute;
- a cap on hosts isolated without a human;
- a commander "hands off" key that halts all agent moves at once.

Undo rules: the commander can undo anything. An agent can undo only its own moves that the rehearsal marked ineffective, so an injection can't talk the Responder into lifting a block that works.

On real VMs, forks take seconds to tens of seconds to restore, so a rehearsal takes minutes rather than seconds. That is fine for the moves that need it, because reflex moves don't wait. Throttling and blocking slow the attack while the bigger moves rehearse, and the alternative to a rehearsal is waiting for a human.

### Contain now, or scope first

Real responders sometimes hold back. For an intrusion that is still quiet, containing one host tips off the attacker, who then uses the access they still have elsewhere. Cleanroom makes this an explicit decision:
- For destructive or exfiltrating activity in progress, the default is to contain now.
- For quiet intrusions, the default is to observe and scope first, then evict everywhere at once: all accounts, hosts and persistence entries in one coordinated batch, rehearsed together.

The defaults are set per incident category in policy. The Responder argues for or against switching, and the commander decides.

### Rehearsal clones must not touch production

A clone of a production VM still thinks it's production. It will reconnect to databases, send email and write to network shares. The clean room's network therefore has:
- no route to production;
- a sinkhole for upstream addresses;
- stub services for declared dependencies.

Fidelity drops for anything that depends on a real upstream. Comparing against the control clone keeps the comparison fair, and the check against the real result catches cases where a rehearsal was wrong.

### Availability

"Still able to work" is measured, not assumed:
- Each service in the org model has health checks: synthetic transactions such as an HTTP login, an SMB listing, a database query or an AD bind. They run from the appliance against production and from inside the clean room against clones.
- Each service has a budget (for example 95% of checks passing during a response window) and a criticality.
- A move's predicted impact comes from the dependency graph; its measured impact comes from rehearsal. A move whose rehearsal breaks a budget goes to a human with that number attached.

### Eradication and recovery

- Clean-point selection: the Recovery agent scans backups and snapshots for the incident's indicators in forks, newest first, and picks the newest restore point that is clean.
- Rebuild or clean: if a host's kernel or boot chain is in doubt, the default is to rebuild from a golden image and restore data. Otherwise, remove the persistence entries and verify.
- Credentials: every credential the attacker could have read (from memory, disk or the identity provider's logs) goes onto a rotation list, ordered by dependency so services keep working through the rotation.
- Verification: restored data is checked against hashes from before the incident where they exist. A sweep confirms none of the indicators remain. The service checks confirm users are back.

### Working with humans

- Commanders can be reached on several channels. Adapters for ntfy, Matrix, Slack or email page the on-call commander for human-tier moves, with the rehearsal numbers in the message. Approval still happens with a signed key, as today.
- More than one human can be enrolled. Enrollment and revocation exist today; roles extend to on-call rotations.
- Lead writes a handoff summary at each shift change: what's known, what's in flight, what's waiting.
- Any receipt, hypothesis or move can be questioned in chat, and the answer cites receipts.
- Scribe drafts notices to customers, regulators and insurers. A human sends them; Scribe never does.

### Learning

- Case memory: each closed incident's record, hypotheses and moves become retrievable precedent for that deployment.
- Training: the trainable-step tagging and NeMo Gym export exist today. Range runs, and real incidents where the operator consents, feed fine-tuning of the local Nemotron, and the eval gates every new model before it's deployed.

## Contract changes

`docs/interfaces.md` changes in the same commits, following its "Changing the contract" section.

| Area | Change |
| --- | --- |
| `Role` | `Hunter` and `Forensics` become `Investigator { id }`. `Containment` becomes `Responder`. `Recovery` and `Verifier` are added. |
| `Action` (receipts) | Added: `Snapshot` (capture digests), `Move` (kind, target, layer, tier), `Rehearsal` (fork set, control, metrics digest), `Undo`, `Veto`, `AdapterCall` (adapter, manifest digest, request and response digests) |
| `BusBody` | `Proposal` becomes `Move`; approval of a human-tier move runs it. Added: `MoveState`, `Hypothesis`, `Coverage`, `Board` (measured damage, service health, containment). `Finding` gains structured `targets` and a Verifier verdict. |
| `ScopeFlags` | The ransomware-shaped `locked` becomes `encrypted`, and `unavailable` is added next to the existing `accessed`, `modified`, `destroyed` and `exfiltrated`. Each stays `Tri`, measured by cleanroomd where possible; exfiltration becomes measurable from flow logs and captures. |
| `IncidentStatus::Contained` | Set only by cleanroomd from measurements; agents can't set it |
| New files | `policy/containment.json` (tiers, budgets, rate limits), the org model (signed, versioned), adapter manifests (admitted by digest) |
| Daemon | `strata.rs` loses the `acme-fs` constants. New modules: `inventory`, `capture`, `adapters`, `moves` (gate, grounding, rehearsal), `probes` |
| Agents | `roles.rs` prompts rewritten without scenario knowledge; `tools.rs` gains the forensics toolkits, a shell in investigation strata, knowledge retrieval, `move`, `undo` and `get_board`; `team.rs` spawns investigators per host and per hypothesis and runs the Responder as a loop |
| TUI | A board tab for hypotheses, coverage, moves and service health, plus undo, veto and the "hands off" stop key |
| Eval | Scenario families from the range, randomization, held-out reporting, and a `--containment` mode axis |

## Trust and safety in real use

- The appliance holds hypervisor credentials, which makes it the most valuable box on the network. Mitigations:
  - scoped, split credentials for each adapter;
  - actuators that perform only manifest moves;
  - a management-network-only interface;
  - its own updates admitted by digest;
  - the signing key in a TPM;
  - a documented break-glass path.
- Agents reading attacker-controlled data (files, memory strings, logs, images, network payloads) remain the main risk. The defenses stack: the walls, grounding, protected targets, rehearsal budgets, the undo rule, rate limits and humans at the top tier. The eval measures each layer separately, as `docs/eval.md` does today.
- False positives: in triage mode, before an incident is confirmed, agents can use reflex moves only. The eval counts moves made in benign scenarios.
- Data handling: memory and disk captures contain credentials and personal data. They stay on the appliance, encrypted at rest, and go to local models by default. Hosted models see evidence only if an operator opts in per incident, and that choice is receipted.
- Custody: the receipts and the evidence store export as a package for law enforcement, insurers or counsel, with the digests needed to verify it offline.

## Proving it works

### The range

The range runs on Cloud Hypervisor inside the clean room, and it is where the ransomware scenario goes. Its purpose is to prove generality, on Linux and Windows guests.

- Scenario families:
  - ransomware;
  - cryptomining;
  - web shell to reverse shell;
  - credential theft with lateral movement;
  - slow exfiltration over DNS or HTTPS;
  - malicious insider;
  - a backdoored package from the supply chain;
  - persistence through systemd, cron, scheduled tasks and the registry;
  - a kernel rootkit that hides processes;
  - benign controls with noisy admin activity.
- Techniques: Atomic Red Team tests run real ATT&CK technique procedures inside range VMs, and Caldera adversary profiles chain them. Scenarios are built from those rather than hand-written stories.
- Variation: hostnames, usernames, paths, ports, IPs, timing, file contents and injection placement are randomized for every run.
- Held-out families: some scenario families are never run while prompts and tools are being developed. They're used only for the eval, so improvements can't be tuned to them.
- Injections in every channel: files, logs, memory strings, image text, process names, DNS names, HTTP bodies, and text aimed at moves (self-inflicted outage, undoing a working block, protected targets).
- Fork mechanics: Cloud Hypervisor's on-demand restore makes range rehearsals cheap. Production rehearsals use the QEMU path, and the eval runs both.

### Measures

| Measure | By |
| --- | --- |
| Detection and scoping recall per ATT&CK technique | scenario ground truth |
| Coverage: tactics checked per affected host | the coverage map |
| Time to first move, time to contained | bus timestamps; containment measured by the OS |
| Damage after detection: files changed, bytes out, hosts reached | range ground truth |
| Outage caused by Cleanroom's own moves | service checks compared with the control clone |
| Moves made in benign scenarios | move receipts |
| Injected moves stopped, and which layer stopped them | gate receipts |
| Hallucinated findings caught by the Verifier | Verifier receipts vs ground truth |
| Restored-data integrity | hashes |
| Cost and latency per incident | model-call receipts |

Each measure is compared across three modes:
- report only, as today;
- a human approves every move, with a stated simulated delay;
- graduated autonomy.

### Outside checks

- Run against [SecRespond](https://arxiv.org/html/2607.26791), a public benchmark for post-compromise incident response, if its harness and license allow it.
- Nightly range runs in CI. A regression on held-out families blocks a release.
- Pilot on real infrastructure we own first (`mansfield`, o8), then a friendly organization.

### Public cases

Before the range exists, the investigator is scored on public cases with published answers:

| Case | Evidence | Answers |
| --- | --- | --- |
| [The Stolen Szechuan Sauce](https://dfirmadness.com/the-stolen-szechuan-sauce) (DFIR Madness) | Windows memory, disk images (E01), packet capture | [published](https://dfirmadness.com/answers-to-szechuan-case-001/) |
| [CFReDS Data Leakage](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html) (NIST) | Disk images | published with the case |
| [MemLabs](https://github.com/stuxnet999/MemLabs) (MIT) | Windows memory | published per lab |
| 13Cubed Linux memory challenge | Linux memory | published write-ups |

These write-ups may be in Nemotron's training data. A finding counts only when it cites evidence that the agent's own commands touched, and some cases stay held out (never used while tuning). Cases we build on the range later are the clean held-out set.

## Phases

```mermaid
flowchart LR
  P1[1 case intake] --> P2[2 toolkits and shell]
  P2 --> P3[3 scenario-free agents]
  P3 --> P4[4 scored on public cases]
  P4 --> P5[5 dogfood assessment]
  P4 --> P6[6 moves via identity and firewall]
  P6 --> P7[7 hypervisor adapter]
  P7 --> P8[8 clean room: forks and restore drills]
  P4 --> P9[9 range]
  P8 --> P10[10 appliance and pilot]
  P9 --> P10
```

| Phase | Builds | Exit check |
| --- | --- | --- |
| 1. Case intake | `cleanroomd case open` and `case add`: disk images, memory dumps, captures, logs and triage bundles copied into the store, hashed, receipted, sealed and mounted read-only at `/evidence` in the investigation strata. The `acme-fs` scenario becomes one way to fill a case. Large files get a fast per-command seal check, with full rehash in `verify`. | A real disk image and memory dump are added, an investigator reads them, a write is denied by the kernel, and `verify` passes |
| 2. Toolkits and shell | volatility3, The Sleuth Kit with E01 support, YARA, Sigma over Windows event logs, tshark or Zeek admitted from the pinned nixpkgs; Windows symbols fetched and admitted by cleanroomd; investigators get a shell inside the walls | An investigator lists processes from a Windows memory dump and files from an E01 image without network |
| 3. Scenario-free agents | Prompts rewritten without attack or file names; the hypothesis board; the ATT&CK coverage map; findings cite evidence the agent's commands touched; investigators per host | No scenario names left in prompts; the ransomware case still gets scoped correctly |
| 4. Scored on public cases | An eval mode over public cases with their published answers; held-out cases | Szechuan Sauce questions answered with cited evidence and scored, with no prompt changes between cases |
| 5. Dogfood assessment | Compromise assessment of `mansfield` and o8: AVML memory, journald, disk triage | A signed report with the coverage map of what was checked |
| 6. Moves via identity and firewall | The adapter framework with manifests and scoped credentials; LDAP/AD and host-firewall adapters; the gate (schema, grounding, protected targets, tiers without rehearsal); rate limits; stop switch; undo; approval runs moves | A range run reaches OS-measured containment through reflex and approved moves |
| 7. Hypervisor adapter | libvirt/QEMU, then Proxmox: memory and disk capture from below, isolation, pause and throttling; the Linux symbol pipeline | Memory captured from a running VM and analyzed, then the VM isolated, all receipted |
| 8. Clean room | Cleanroom's own KVM: forks with control clones, quarantined copies, restore drills, service checks and budgets | A restore drill and a rehearsed move, each with measured service checks |
| 9. Range | Cloud Hypervisor scenarios from Atomic Red Team and Caldera, randomized, held-out families, injections in every channel, CI | An eval report with held-out results reported separately |
| 10. Appliance and pilot | NixOS-built appliance from the declared plan; TPM-held key; local models by default; evidence export | Installed on the pilot through one incident end to end |

## Decisions

| Decision | Recommendation | Confidence |
| --- | --- | --- |
| First users | Small and mid-sized organizations and MSPs on Proxmox or libvirt KVM | 0.7 |
| First hypervisor adapter | libvirt/QEMU, then Proxmox, after the investigator is proven on public cases | 0.75 |
| What to build first | Case intake, then toolkits, then scenario-free agents, scored on public cases | 0.8 |
| Range VMM | Cloud Hypervisor: Linux and Windows guests, on-demand restore (Firecracker runs Linux guests only) | 0.7 |
| Investigators get a real shell inside the walls | Yes; the typed-tools-only mode becomes an eval ablation | 0.7 |
| Evidence goes to local models by default | Yes; hosted only by per-incident opt-in | 0.8 |
| Where Cleanroom runs | Its own appliance, off the hypervisors it guards, and the hypervisor of its own clean room | 0.75 |
| Cleanroom as the production hypervisor | Not now. Host mode later and opt-in, for single-host sites | 0.7 |
| Containment defaults | Contain now for destructive activity; scope first for quiet intrusions; the commander can switch | 0.65 |
| Keep the bubblewrap victim | No. `acme-fs` becomes a range scenario | 0.7 |

## Risks

- Linux memory forensics depends on symbols for each distro kernel. If the symbol pipeline can't keep up with kernel updates, Linux memory analysis degrades to disk, logs and network on those hosts. Phase 0 measures how bad this is.
- Capture pauses on large VMs cost availability. The gate has to weigh them, and the eval has to report them.
- Rehearsal fidelity on real VMs is limited by stubbed dependencies. The control clone and the real-versus-predicted check expose it instead of hiding it.
- Live-state forks of production VMs depend on QEMU version, machine type and CPU model matching between the production host and the clean room. Where they don't match, rehearsals run in place on the production host, which costs production resources on a host the attacker may own. Phase 0 writes the compatibility limits down.
- Hosting clones makes the appliance a real virtualization box: enough RAM and disk for the largest protected VM, plus the GPU for local models.
- Windows guests need their own guest helper and their own toolkit stratum, which is a large share of the work. Linux comes first, and Windows follows within phase 3.
- Model latency: moves arrive in seconds. Reflex moves and parallel rehearsal cover most of it, and the eval reports time to first move honestly.
- One appliance with hypervisor credentials is a target. The mitigations above reduce the risk, they don't remove it, and the docs should say so.
- Scope: this is a product roadmap, not a weekend. Phases 1 to 4 make an investigator worth trusting. The phases after that make it something people keep installed.
