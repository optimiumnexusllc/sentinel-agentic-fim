<p align="center">
  <img src="docs/images/banner.svg" alt="SENTINEL-AGENTIC-FIM — file integrity monitoring for banks" width="100%">
</p>

<p align="center">
  <b>What changed · who did it · whether it was planned · how serious it is · and the evidence for the auditor.</b><br>
  Linux (x64, arm64), Windows, macOS, Kubernetes, databases, network devices — 100 % on-premise, air-gap ready, 10,000 agents per server — white label.<br>
  A product of Optimium Nexus LLC. · <a href="README.md">Français</a>
</p>

<p align="center"><img src="docs/images/console-tableau-de-bord.png" alt="SENTINEL command centre: security posture, open alerts, integrity activity, compliance" width="100%"></p>

> **Version 1.9.0 released on 23 December 2026** ([download](https://github.com/optimiumnexusllc/sentinel-agentic-fim/releases/tag/v1.9.0)): active / active or active / passive **high-availability cluster** with automatic failover, **Cyber Resilience Act** readiness (support period, CSAF advisories, SBOM, disclosure policy, decommissioning), and **release signing** built into the pipeline (Authenticode, GPG, Apple notarization). [All versions](CHANGELOG.md)

## In short

SENTINEL-AGENTIC-FIM is a file integrity monitoring (FIM) and configuration integrity platform built for banks and payment processors. It covers PCI DSS 4.0.1 (10.2, 10.3.4, 10.7.2, 11.5, 6.4.3, 11.6.1), DORA (art. 9, 10, 17–19), ISO/IEC 27001:2022 (A.8.9, A.8.15, A.8.16, A.8.32) and SWIFT CSCF (6.2, 6.4).

**Console languages.** French and English: account menu, sign-in page or `?lang=en`. The on-premise AI answers in the configured language.

## At a glance

| Area | What you get |
|---|---|
| **Detect** | Real-time FIM on Linux (fanotify, eBPF), Windows (NTFS journal, audit 4663) and macOS (kqueue), registry, Kubernetes nodes, network devices without agent, payment pages (PCI 6.4.3 / 11.6.1), **database catalogs** (PostgreSQL, MySQL, SQL Server, Oracle) |
| **Attribute** | Writing process, account, logon session, enterprise directory identity (AD / LDAP), Kubernetes pod |
| **Decide** | Reconciliation with ServiceNow, Jira **and Git**, **SBOM / Sigstore provenance**, multi-host campaigns, learned noise under analyst control, explained risk score, on-premise AI investigation agent |
| **Correct** | **One-click rollback** from any event; created file quarantined; signed order |
| **Harden** | CIS-style assessment: 133 Linux and Windows checks, score, drift alerts, exceptions under four eyes |
| **Protect** | File locks, automatic restore, ransomware response, decoys, kernel write blocking |
| **Prove** | Ed25519-signed baselines, archive sealed with **post-quantum signatures and RFC 3161 timestamps**, **TPM 2.0 / IMA attestation**, chained audit log, compliance reports |
| **Operate** | One-command deployment (`deploy.sh`), offline appliance, **10,000 agents per server**, **active / active cluster with automatic failover**, **tenants (MSSP)**, **MCP server**, full white label |

## What no FIM on the market does

| | Capability | In practice |
|---|---|---|
| 1 | **Ten-year tamper-proof archive** | Each day of events is signed with Ed25519 **and SLH-DSA** (FIPS 205, quantum-resistant), then **RFC 3161 timestamped** by a third-party authority, verifiable outside the platform ([doc](docs/PREUVE-LONG-TERME.md)). |
| 2 | **Git drift** | The reviewed branch of a repository (Ansible, Puppet, Terraform) is the expected state. A matching deployment is recognised with its commit and author; anything else is drift ([doc](docs/DERIVE-GIT.md)). |
| 3 | **Software provenance** | CycloneDX and SPDX SBOMs, **Sigstore** signatures of your pipelines verified offline: every binary is linked to the pipeline, repository and commit that built it ([doc](docs/PROVENANCE.md)). |
| 4 | **Change campaigns** | The same content on several hosts is judged as a whole: legitimate deployment, out-of-scope deployment, or **lateral propagation** (MITRE T1570) ([doc](docs/CAMPAGNES.md)). |
| 5 | **One-click rollback** | The exact previous version is restored, or the created file quarantined, by signed order; a newer change is never overwritten ([doc](docs/RETOUR-ARRIERE.md)). |
| 6 | **Learned noise, human-governed** | Recurring benign changes are learned and proposed; they lower risk only after analyst approval ([doc](docs/BRUIT.md)). |
| 7 | **TPM 2.0 and IMA attestation** | The TPM vouches for the boot chain and everything the kernel executed ([doc](docs/ATTESTATION.md)). |
| 8 | **MCP server** | Your AI assistant queries the platform over the Model Context Protocol: read-only tools, revocable tokens, every call audited ([doc](docs/MCP.md)). |

<table>
<tr>
<td width="50%"><img src="docs/images/console-alerte-propagation.png" alt="Critical alert: web shell dropped on three front ends within an hour, lateral propagation T1570"></td>
<td width="50%"><img src="docs/images/console-campagnes.png" alt="Change campaign: same content on three web servers, no justification"></td>
</tr>
<tr>
<td align="center"><sub>The same web shell on three front ends within an hour: risk 100, T1570</sub></td>
<td align="center"><sub>The matching campaign: three hosts, no change ticket, no Git commit, no package</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/console-derive-git.png" alt="Git drift against the reviewed branch"></td>
<td width="50%"><img src="docs/images/console-sceaux.png" alt="Archive seals: chain intact, post-quantum signature valid, timestamp recognised"></td>
</tr>
<tr>
<td align="center"><sub>Git drift, host by host, with the reference commit and its author</sub></td>
<td align="center"><sub>Sealed archive: chain intact, SLH-DSA valid, timestamp recognised</sub></td>
</tr>
</table>

Bank prerequisites: **10,000 agents** per server measured with zero errors ([doc](docs/PERFORMANCE.md)), isolated **tenants** for MSSPs ([doc](docs/MANDANTS.md)), releases signed with **Sigstore and SLSA** ([doc](docs/SIGNATURE-LIVRAISONS.md)), continuous security scans (govulncheck, staticcheck, OWASP ZAP), **CSPN** security target prepared ([doc](docs/cspn/CIBLE-DE-SECURITE.md)), and **Cyber Resilience Act** readiness: support until December 2031, CycloneDX SBOM, CSAF advisories, security.txt, security-only updates, secure decommissioning ([gap analysis](docs/CRA.md)).

## Quick start

```bash
curl -fsSL https://raw.githubusercontent.com/optimiumnexusllc/sentinel-agentic-fim/main/deploy.sh \
  | sudo bash -s -- --public-host fim.bank.local --open-firewall -y
```

`deploy.sh` fetches the platform (git clone, verified GitHub release or offline bundle), builds it, installs the server, the console, the backups, the local agent and the system branding. Run again, the same command upgrades with a backup and automatic rollback.

High availability, cluster with automatic failover (active / active or active / passive, three voters: two servers and a witness; see [HAUTE-DISPONIBILITE.md](docs/HAUTE-DISPONIBILITE.md)):

```bash
# first server: founds the cluster
sudo sentinel-fim-server-setup cluster init --name production --mode active-active --node fim-a \
     --member fim-a=fim-a.bank.local:8443 --member fim-b=fim-b.bank.local:8443 --witness witness=witness.bank.local:8445
# witness, then second server (cluster-join.conf copied over a secure channel)
sudo sentinel-fim-server-setup cluster witness --bundle cluster-join.conf --node witness
sudo sentinel-fim-server-setup cluster join --bundle cluster-join.conf --node fim-b
sudo sentinel-fim-server-setup cluster status
```

The leader is elected by a majority and is the only writer; in active / active every server serves agents and operators and relays writes to the leader. Two leaders never serve at the same time (durable votes, most recent data required, leader lease). A planned stop of the leader loses nothing: it waits until a follower holds its writes.

<p align="center"><img src="docs/images/cluster.svg" width="100%" alt="SENTINEL cluster: agents and operators served by both servers, fim-paris leader and sole writer, fim-lyon follower copying the data and relaying writes, a witness that votes without data"></p>

<table>
<tr>
<td width="50%"><img src="docs/images/console-haute-disponibilite.png" alt="Console, Settings, High availability: production-paris cluster in active / active mode, leader fim-paris, 3 of 3 voters reachable"></td>
<td width="50%"><img src="docs/images/console-bascule-automatique.png" alt="Console right after the leader crashed: fim-paris elected at term 9, fim-lyon unreachable, lease valid with 2 of 3 voters"></td>
</tr>
<tr>
<td align="center"><sub>Cluster in service: leader, term, reachable voters, copy lag, lease</sub></td>
<td align="center"><sub>Right after a hard crash of the leader: automatic election, a majority (2 of 3) is enough</sub></td>
</tr>
</table>

<p align="center"><img src="docs/images/terminal-bascule-automatique.png" width="100%" alt="Terminal: the leader fim-lyon is killed, fim-paris becomes leader at term 9 in 4.1 seconds"></p>
<p align="center"><sub>Real output (French console): hard crash of the leader, new leader elected in 4.1 s</sub></p>

High availability, two servers with manual failover:

```bash
# on the primary
sudo sentinel-fim-server-setup ha token --peer standby.bank.local:8443
# on the standby
sudo sentinel-fim-server-setup ha standby --primary primary.bank.local:8443 --token-file ha-token
# failover
sudo sentinel-fim-server-setup ha promote
```

## Validated end to end

Every change runs real-system recipes (GitHub Actions): Ubuntu 22.04/24.04 (x64, arm64), Windows Server 2022/2025, macOS 15 (Apple Silicon and Intel), a KVM appliance that reboots, a kind Kubernetes cluster, two-server high availability, a three-node cluster with automatic failover, PostgreSQL 16, MySQL 8, SQL Server 2022 and Oracle 23ai, Active Directory and OpenLDAP, eBPF kernel sensor, on-premise LLM, software TPM (swtpm), NIST ACVP vectors, 10,000-agent load test, OWASP ZAP.

## Documentation

The detailed documentation is written in French (`docs/`). Main entry points:

| Document | Topic |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | components, flows, security model |
| [DEPLOIEMENT.md](docs/DEPLOIEMENT.md) | deployment, integrations, standby server |
| [HAUTE-DISPONIBILITE.md](docs/HAUTE-DISPONIBILITE.md) | cluster: active / active, active / passive, automatic failover |
| [AGENTS.md](docs/AGENTS.md) | agents: Linux, Windows, macOS, AIX, Solaris |
| [PREUVE-LONG-TERME.md](docs/PREUVE-LONG-TERME.md) | post-quantum seals, RFC 3161 timestamps |
| [DERIVE-GIT.md](docs/DERIVE-GIT.md) · [PROVENANCE.md](docs/PROVENANCE.md) | Git reference; SBOM and Sigstore |
| [CAMPAGNES.md](docs/CAMPAGNES.md) · [BRUIT.md](docs/BRUIT.md) · [RETOUR-ARRIERE.md](docs/RETOUR-ARRIERE.md) | campaigns, learned noise, rollback |
| [ATTESTATION.md](docs/ATTESTATION.md) · [MCP.md](docs/MCP.md) | TPM attestation; MCP server |
| [MANDANTS.md](docs/MANDANTS.md) · [PERFORMANCE.md](docs/PERFORMANCE.md) | tenants; 10,000 agents |
| [DURCISSEMENT.md](docs/DURCISSEMENT.md) · [BASES-DE-DONNEES.md](docs/BASES-DE-DONNEES.md) | CIS assessment; database integrity |
| [CONFORMITE.md](docs/CONFORMITE.md) | PCI DSS, DORA, ISO 27001, SWIFT mapping |
| [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) | releases; vulnerability reporting |

## Licence

Proprietary — © 2026 Optimium Nexus LLC. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
