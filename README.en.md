<p align="center">
  <img src="docs/images/banner.svg" alt="SENTINEL-AGENTIC-FIM — file integrity monitoring for banks" width="100%">
</p>

<p align="center">
  <b>What changed · who did it · whether it was planned · how serious it is · and the evidence for the auditor.</b><br>
  Linux (x64, arm64) and Windows Server — 100 % on-premise, air-gap ready — white label.<br>
  A product of Optimium Nexus LLC. · <a href="README.md">Français</a>
</p>

## In short

SENTINEL-AGENTIC-FIM is a file integrity monitoring (FIM) and configuration integrity platform built for banks and payment processors. It covers PCI DSS 4.0.1 (10.2, 10.3.4, 10.7.2, 11.5, 6.4.3, 11.6.1), DORA (art. 9, 10, 17–19), ISO/IEC 27001:2022 (A.8.9, A.8.15, A.8.16, A.8.32) and SWIFT CSCF (6.2, 6.4).

**Console languages.** The console is available in **French and English**: open the account menu or the sign-in page and choose *English* (or add `?lang=en` to the URL). The choice is kept per browser; the browser language is used by default. The answers of the on-premise AI follow the *Settings → AI agent → Language of the AI answers* setting.

## Capabilities

| Area | What you get |
|---|---|
| **Detect** | Real-time FIM on Linux (fanotify, eBPF) and Windows (NTFS journal, audit 4663), registry, payment pages (PCI 6.4.3 / 11.6.1), **database catalogs** (PostgreSQL, MySQL/MariaDB, SQL Server, Oracle) with the code difference of stored procedures |
| **Attribute** | Writing process, account, logon session, enterprise directory identity (AD / LDAP) |
| **Decide** | Reconciliation with approved changes (ServiceNow, Jira), risk score explained, expert system and optional on-premise AI investigation agent |
| **Harden** | **CIS-style configuration assessment**: 78 Linux and 55 Windows checks, score, drift alerts, dated exceptions under four eyes, auditor report |
| **Protect** | File locks, automatic restore, ransomware response, decoys, kernel write blocking |
| **Prove** | Signed baselines (Ed25519), sealed event segments, chained audit log, compliance reports |
| **Operate** | One-command deployment (`deploy.sh`), all-in-one offline appliance, **active/passive high availability** with automatic agent failover, backups, upgrade with rollback, full white label |

## Quick start

```bash
curl -fsSL https://raw.githubusercontent.com/optimiumnexusllc/sentinel-agentic-fim/main/deploy.sh \
  | sudo bash -s -- --public-host fim.bank.local --open-firewall -y
```

`deploy.sh` fetches the platform (git clone, verified GitHub release or offline bundle), builds it, installs the server, the console, the backups, the local agent and the system branding. Run again, the same command upgrades with a backup and automatic rollback.

High availability, second server:

```bash
# on the primary
sudo sentinel-fim-server-setup ha token --peer standby.bank.local:8443
# on the standby
sudo sentinel-fim-server-setup ha standby --primary primary.bank.local:8443 --token-file ha-token
# failover
sudo sentinel-fim-server-setup ha promote
```

## Validated end to end

Every change runs real-system recipes (GitHub Actions): Ubuntu 22.04/24.04 (x64, arm64), Windows Server 2022/2025, a KVM appliance that reboots, two-server high availability, PostgreSQL 16, MySQL 8, SQL Server 2022 and Oracle 23ai, Active Directory and OpenLDAP, eBPF kernel sensor, on-premise LLM.

## Documentation

The detailed documentation is written in French (`docs/`). Main entry points:

| Document | Topic |
|---|---|
| [DEPLOIEMENT.md](docs/DEPLOIEMENT.md) | deployment, agents, integrations, high availability (§7) |
| [DURCISSEMENT.md](docs/DURCISSEMENT.md) | configuration assessment (CIS) |
| [BASES-DE-DONNEES.md](docs/BASES-DE-DONNEES.md) | database integrity |
| [CONFORMITE.md](docs/CONFORMITE.md) | PCI DSS, DORA, ISO 27001, SWIFT mapping |
| [SECURITY.md](SECURITY.md) | vulnerability reporting |

## Licence

Proprietary — © Optimium Nexus LLC. All rights reserved.
