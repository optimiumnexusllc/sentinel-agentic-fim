# Revendre en marque blanche

## 1. Changer la marque (5 minutes)

1. Copier `brand/brand.example.json` et l'adapter : `name`, `short`, `tagline`, `vendor`, `support_url`, `support_mail`, `agent_name`, `primary`, `secondary`, `danger`, `logo_svg` (SVG en ligne, optionnel), `default_org`.
2. Lancer le serveur avec `--brand /etc/sentinel-fim/brand.json` (ou `SAF_BRAND`).

La console, la page de connexion, les rapports de conformité, les dossiers auditeur, les notifications, les scripts d'installation et l'émetteur CEF reprennent la nouvelle marque. La PKI interne générée au premier démarrage porte aussi le nom de la marque.

Pour un changement en profondeur (noms des binaires, des services et des répertoires sur les postes : `sentinel-fim-*`, `/opt/sentinel-fim`), remplacer ces chaînes dans `packaging/` et dans `server/internal/saf/web/install/` puis reconstruire les paquets.

## 2. Modèle de commercialisation suggéré

| Offre | Contenu |
|---|---|
| Licence par actif surveillé / an | Serveur + agents + mises à jour + support |
| Option temps réel noyau | Capteur eBPF, mode blocage |
| Option conformité | Rapports PCI DSS / DORA / ISO / SWIFT, dossiers auditeur |
| Services | Intégration ServiceNow/Jira, profils sur mesure par application, accompagnement à l'audit |

Les composants open source étant gratuits, la valeur facturée repose sur le serveur, la console, l'agent d'analyse, la conformité, l'intégration et le support — qui sont propriétaires.

## 3. Obligations de licence (à respecter impérativement)

- **Ne jamais** présenter osquery, Tetragon ou Cilium comme vos produits, ni utiliser leurs noms ou logos pour désigner l'offre. Mentionner leur présence dans la documentation et la nomenclature (SBOM) est une **obligation** et un argument de transparence pour les banques.
- Livrer les fichiers de `LICENSES/` (déjà inclus dans les paquets) et `THIRD_PARTY_NOTICES.md`.
- Programmes BPF et bpftool (GPL-2.0) : redistribués sans modification ; source disponible (sous-modules `upstream/`). Ne pas les modifier sans publier vos modifications.
- osquery est utilisé sous la branche **Apache-2.0** de sa double licence.
- Faire valider ce montage par un conseil en propriété intellectuelle avant la première vente.

## 4. Nom commercial

« Sentinel » est un terme très utilisé en cybersécurité (Microsoft Sentinel, SentinelOne). Avant de déposer ou d'exploiter **SENTINEL-AGENTIC-FIM**, faites réaliser une recherche d'antériorité de marque (INPI, EUIPO, USPTO) en classes 9 et 42. Le nom se change par configuration (section 1).
