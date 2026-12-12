# Politique de sécurité

## Signaler une vulnérabilité

Merci de **ne pas ouvrir de ticket public** pour une faille de sécurité.

Écrivez à **contact@optimiumnexusllc.com**, objet « [SECURITE] SENTINEL-AGENTIC-FIM », en indiquant :
- la version concernée (`sentinel-fim-server -version`, `sentinel-fim-agent version`) ;
- le composant (serveur, console, agent Linux ou Windows, collecteur, installeur) ;
- les étapes pour reproduire, et l'impact estimé ;
- si possible, une preuve de concept non destructive.

| Étape | Délai |
|---|---|
| Accusé de réception | 2 jours ouvrés |
| Qualification et score CVSS | 5 jours ouvrés |
| Correctif d'une faille critique ou élevée | 30 jours au plus, publication coordonnée |

Nous ne poursuivons pas les chercheurs qui agissent de bonne foi, sans accéder aux données de tiers ni dégrader un service.

## Versions prises en charge

| Version | Correctifs de sécurité |
|---|---|
| 1.8.x | ✅ |
| 1.7.x | ✅ jusqu'à la sortie de 1.9.0 |
| < 1.7 | ❌ mettre à jour (`sudo ./install.sh` avec le nouveau paquet) |

## Principes de conception

- **Aucune dépendance externe** côté serveur et agents (bibliothèque standard Go) : surface de chaîne d'approvisionnement réduite.
- **Canal agent → serveur** : TLS 1.2+ avec autorité épinglée ; aucun port en écoute sur les hôtes surveillés.
- **Intégrité** : politiques, commandes, références et packs de marque signés **Ed25519** ; journal d'audit chaîné SHA-256 avec tête signée.
- **Secrets** : 0600 (Linux), DPAPI portée machine (Windows), clés d'API et secrets SSO scellés AES-GCM côté serveur.
- **Console** : CSP stricte (`script-src 'self'`, aucun encadrement sauf l'aperçu de marque par elle-même), cookies `HttpOnly` et `SameSite=Strict`, MFA, quatre yeux pour toute réduction de la surveillance.
- **Service** : compte dédié, systemd durci (score `systemd-analyze security` 3.8 « OK »).

Avant la production, une **signature de code** (Authenticode, GPG) et un **test d'intrusion indépendant** sont exigés : voir [docs/MISE-EN-PRODUCTION.md](docs/MISE-EN-PRODUCTION.md).
