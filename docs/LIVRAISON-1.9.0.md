# Livraison 1.9.0 : liste de contrôle

**Produit :** SENTINEL-AGENTIC-FIM 1.9.0. Comprend le serveur tout-en-un, les agents natifs Linux, Windows, macOS, AIX et Solaris, et le collecteur.
**Chaîne de compilation :** Go 1.26.12.
**Contenu :** mises en conformité CRA, revue de sécurité, accessibilité, correctif de 40 vulnérabilités de la bibliothèque standard Go (avis SAF-2026-001). Le détail est dans [CHANGELOG.md](../CHANGELOG.md).

Cochez chaque ligne et notez le nom de la personne et la date. La livraison s'arrête à la première case qui ne peut pas être cochée.

## 1. Avant la publication (éditeur)

- [ ] Les 16 recettes sont vertes sur le commit à étiqueter : ci, security, release, e2e-* et perf. Si une exécution a été annulée parce qu'un commit plus récent l'a remplacée, elle ne compte pas : seul le dernier commit fait foi.
- [ ] `security` : govulncheck ne signale **aucune** vulnérabilité, staticcheck et OWASP ZAP sont propres.
- [ ] `ci` : les trois campagnes de fuzzing (SVG, SBOM, motifs de chemins) passent sans plantage.
- [ ] La revue de code est faite sur l'écart avec 1.8.0. Une revue multi-angle est disponible : `/review-council:review-council`, à lancer vous-même.
- [x] Le CHANGELOG est à jour. Renommer la section « Non publié » en `## [1.9.0] - AAAA-MM-JJ` : le workflow `release` en tire les notes de version.
- [x] Version 1.9.0 partout : `server/internal/saf/brand.go`, `server/internal/agent/agent.go`, docker-compose, Ansible, documentation. Vérification : `grep -rn "1\.8\.0" --include=*.go --include=*.yml --include=*.md . | grep -vi tetragon` ne doit renvoyer que l'historique.
- [ ] Moyens de signature fournis ([SIGNATURE-LIVRAISONS.md](SIGNATURE-LIVRAISONS.md)) : Azure Artifact Signing (Windows), clé GPG (rpm, deb, SHA256SUMS), Developer ID Apple (macOS) ; **obligatoire pour une banque**. La section « Signatures » des notes de publication dit ce qui a été signé.
- [x] Étiquette `v1.9.0` poussée par l'éditeur. Le workflow `release` publie alors :
  - les paquets ;
  - `SHA256SUMS`, signé par Sigstore ;
  - les attestations SLSA ;
  - `sentinel-agentic-fim-1.9.0.cdx.json`, la SBOM, qui doit lister 16 binaires.
- [x] Après publication, passer l'avis `csaf/saf-2026-001.json` de `interim` à `final` : `tracking.status`, nouvelle révision dans `revision_history`, `current_release_date`.

## 2. Vérification de la livraison (client, avant installation)

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/optimiumnexusllc/sentinel-agentic-fim/.github/workflows/release.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify sentinel-agentic-fim-server-1.9.0-linux-amd64.tar.gz -R optimiumnexusllc/sentinel-agentic-fim
```

- [ ] Signature Sigstore valide, empreintes conformes, attestation SLSA vérifiée.
- [ ] SBOM importée dans la plateforme (Provenance logicielle) ou dans l'outil de gestion des tiers de la banque (DORA).
- [ ] Le comité des changements a enregistré et approuvé la mise à jour. La plateforme reconnaît ensuite les fichiers du paquet comme un changement autorisé.

## 3. Recette (préproduction)

- [ ] **Sauvegarde du répertoire de données.** `deploy.sh` en fait une automatiquement et revient en arrière en cas d'échec ; une copie externe reste exigée.
- [ ] Mise à jour du serveur : `sudo ./deploy.sh --bundle sentinel-agentic-fim-server-1.9.0-linux-amd64.tar.gz`.
- [ ] `sentinel-fim-server -version` affiche 1.9.0 ; `/healthz` répond `ok`.
- [ ] La console affiche « support décembre 2031 » dans son pied de page.
- [ ] `curl https://<serveur>/.well-known/security.txt` renvoie `Contact:` et `Expires:` dans moins d'un an. `Canonical:` donne le nom public du serveur, et non l'en-tête Host envoyé par le client.
- [ ] `/security/policy` et `/security/advisories/` répondent. `/api/product/sbom` répond **401 sans session**.
- [ ] Charte de marque blanche : `security_contact` renseigné (contact sécurité du revendeur s'il est fabricant au sens du CRA). Sinon, le contact de l'éditeur s'applique.
- [ ] Agents : Paramètres → Agents → **« Mettre à jour les agents du groupe »** sur un groupe pilote. L'option « Correctifs de sécurité uniquement » refuse le passage de 1.8 à 1.9 : c'est le comportement attendu, puisqu'il s'agit d'une version fonctionnelle.
- [ ] Le groupe pilote rapporte la version 1.9.0 et aucune alerte d'altération.
- [ ] Scénario de bout en bout : modifier `/etc/hosts` sur un hôte pilote. Vérifier l'alerte, l'auteur attribué, le retour arrière depuis l'événement et la vérification du journal d'audit, qui doit rester intègre.
- [ ] Navigation au clavier dans la console : ouvrir une alerte puis une fenêtre, Tab reste dans la fenêtre, Échap la ferme et rend le focus.

## 4. Production

- [ ] Fenêtre de changement ouverte et changement approuvé, rattaché dans la plateforme par la référence du changement.
- [ ] Serveur principal mis à jour, puis le serveur de secours en haute disponibilité (même paquet). Vérifier que la réplication reprend.
- [ ] Cluster ([HAUTE-DISPONIBILITE.md](HAUTE-DISPONIBILITE.md)) : mettre à jour les suiveurs et l'arbitre un par un, puis `cluster stepdown` sur le meneur et le mettre à jour. Vérifier `cluster status` (tous les votants « ok », bail valide) après chaque nœud.
- [ ] Agents mis à jour par vagues :
  - 10 % du parc ;
  - observation pendant 30 min ;
  - 50 % ;
  - observation ;
  - le reste.
- [ ] Hôtes AIX et Solaris : copie manuelle du binaire. La mise à jour à distance ne couvre que Linux et Windows.
- [ ] Collecteurs de DMZ et relais mis à jour.

## 5. Critères de retour arrière (décidés avant de commencer)

Revenir à 1.8.x (`deploy.sh` avec le paquet précédent, sauvegarde restaurée) si l'un de ces cas se produit :

| Signal | Seuil |
|---|---|
| Agents silencieux après mise à jour | plus de 2 % d'une vague, ou un hôte critique (C1) |
| Alertes « altération de l'état local » | **une seule** sans explication |
| Latence d'ingestion (p99) | plus de 2 s pendant 15 min (référence de la recette perf : p99 de 8 ms, voir PERFORMANCE.md) |
| Vérification du journal d'audit ou des sceaux | tout échec |
| Connexion à la console | échec SSO, MFA ou annuaire pour les comptes d'astreinte |

Pour revenir en arrière sur les agents : envoyer la commande « Mettre à jour » après avoir republié le binaire 1.8.x dans `dist/`. L'agent conserve aussi l'ancien binaire sous `.old`.

## 6. Après la livraison

- [ ] Métriques nominales pendant 24 h : agents connectés, débit, alertes de santé.
- [ ] Clients et revendeurs informés : version, avis SAF-2026-001, nouvelle période de support, nouveaux champs de charte CRA.
- [ ] Avis CSAF publié au statut `final`.
- [ ] Dossier technique CRA (annexe VII) complété avec la SBOM, les résultats des recettes et le rapport d'analyse d'écart. Conservation 10 ans.
