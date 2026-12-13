# Politique de sécurité

## Signaler une vulnérabilité

Merci de **ne pas ouvrir de ticket public** pour une faille de sécurité.

Point de contact unique : **contact@optimiumnexusllc.com**, objet « [SECURITE] SENTINEL-AGENTIC-FIM ». Chaque console publie aussi ce contact dans `/.well-known/security.txt` (RFC 9116), et sa politique complète sous `/security/policy`. Indiquez :
- la version concernée (`sentinel-fim-server -version`, `sentinel-fim-agent version`) ;
- le composant (serveur, console, agent Linux, Windows ou macOS, collecteur, installeur) ;
- les étapes pour reproduire, et l'impact estimé ;
- si possible, une preuve de concept non destructive.

| Étape | Délai |
|---|---|
| Accusé de réception | 2 jours ouvrés |
| Qualification et score CVSS v3.1 | 5 jours ouvrés |
| Correctif d'une faille critique ou élevée | 30 jours au plus |
| Correctif d'une faille moyenne | 90 jours au plus |
| Avis public (CSAF 2.0) | à la publication du correctif |

**Coordination.** Une vulnérabilité activement exploitée est notifiée au CSIRT coordinateur et à l'ENISA, par la plateforme unique de signalement (règlement (UE) 2024/2847, art. 14) :
- alerte précoce sous 24 heures ;
- notification sous 72 heures ;
- rapport final au plus tard 14 jours après la mise à disposition du correctif.

Le chercheur est informé de chaque étape et crédité s'il le souhaite.

**Sphère de sécurité.** Nous ne poursuivons pas les chercheurs qui agissent de bonne foi : sans accéder aux données de tiers, sans dégrader un service, sans exfiltrer de données.

## Avis de sécurité

Les vulnérabilités corrigées sont publiées au format **CSAF 2.0**, dans [server/internal/saf/csaf/](server/internal/saf/csaf/). Chaque console les sert aussi sous `/security/advisories/`, avec les métadonnées de fournisseur dans `/.well-known/csaf/provider-metadata.json`.

| Avis | Objet | Corrigé dans |
|---|---|---|
| SAF-2026-001 | 40 vulnérabilités de la bibliothèque standard Go (chaîne go1.24.13) | 1.9.0 (chaîne go1.26.12) |

## Période de support et versions

**Période de support : jusqu'en décembre 2031.** La date est affichée dans le pied de la console et dans `/api/product/lifecycle`.

- **x.y.Z** : correctifs de sécurité et corrections uniquement, sans nouvelle fonction. La console propose « Correctifs de sécurité uniquement » pour mettre à jour les agents sans changer de ligne x.y.
- **x.Y.0** : évolutions.
- Correctifs gratuits. Chaque mise à jour de sécurité reste téléchargeable 10 ans après sa publication.
- Nomenclature logicielle (CycloneDX) publiée avec chaque version. Celle du serveur en marche est servie aux utilisateurs authentifiés sous `/api/product/sbom`.

| Version | Correctifs de sécurité |
|---|---|
| 1.9.x | ✅ |
| 1.8.x | ✅ jusqu'à la sortie de 1.10.0 |
| < 1.8 | ❌ mettre à jour (`sudo ./install.sh` avec le nouveau paquet) |

Position au regard du Cyber Resilience Act : [docs/CRA.md](docs/CRA.md). Mise hors service et effacement des données : [docs/MISE-HORS-SERVICE.md](docs/MISE-HORS-SERVICE.md).

## Principes de conception

- **Aucune dépendance externe** côté serveur et agents (bibliothèque standard Go) : surface de chaîne d'approvisionnement réduite.
- **Canal agent → serveur** : TLS 1.2+ avec autorité épinglée ; aucun port en écoute sur les hôtes surveillés.
- **Intégrité** : politiques, commandes, références et packs de marque signés **Ed25519** ; journal d'audit chaîné SHA-256 avec tête signée.
- **Secrets** : 0600 (Linux), DPAPI portée machine (Windows), clés d'API et secrets SSO scellés AES-GCM côté serveur.
- **Console** : CSP stricte (`script-src 'self'`, aucun encadrement sauf l'aperçu de marque par elle-même), cookies `HttpOnly` et `SameSite=Strict`, MFA, quatre yeux pour toute réduction de la surveillance.
- **Service** : compte dédié, systemd durci (score `systemd-analyze security` 3.8 « OK »).

Avant la production, une **signature de code** (Authenticode, GPG) et un **test d'intrusion indépendant** sont exigés : voir [docs/MISE-EN-PRODUCTION.md](docs/MISE-EN-PRODUCTION.md).
