# Marque blanche

Version 1.9.0. Le module de marque blanche change l'apparence et l'identité de tout le produit, de la page de connexion jusqu'à l'écran de démarrage de l'appliance, sans reconstruire les paquets.

## 1. Vue d'ensemble

| Niveau | Où | Pour qui |
|---|---|---|
| **Charte de base** | fichier JSON de l'éditeur (`--brand`, `SAF_BRAND`) | revendeur : nom, éditeur, mentions, champs verrouillés |
| **Profils de marque** | console → Configuration → **Marque blanche** | administrateur : tout le reste, avec aperçu en direct |
| **Packs de marque** | fichier JSON signé (images incluses) | transfert entre serveurs (recette → production), sauvegarde |

**Un profil actif, d'autres servis par nom d'accès.**
- Un seul profil est actif : la console, les rapports, les notifications, le SIEM, le MFA et le système de l'appliance l'utilisent.
- D'autres profils peuvent être liés à des noms d'hôte. Par exemple, `fim.filiale-b.example` affiche la marque de la filiale B sur le même serveur. Ajoutez ces noms au certificat (`--public-host`).

## 2. Ce qui se personnalise

| Onglet | Éléments |
|---|---|
| **Identité** | nom du produit, nom court, sous-titre, accroche, éditeur, raison sociale, adresse, site, assistance (lien, adresse, téléphone), copyright, liens confidentialité / conditions / aide, organisation par défaut, nom de l'agent affiché |
| **Logos et images** | logo (emblème), logo horizontal, icône d'onglet, image de la page de connexion, logo des rapports, police WOFF2 (normale et grasse), fond du menu GRUB, logo et nom de l'écran de démarrage |
| **Couleurs et thème** | 6 couleurs (principale, secondaire, critique, succès, avertissement, information), palettes prêtes à l'emploi, thème **sombre, clair ou selon le poste**, fond et panneaux, arrondi des angles, police (système, humaniste, géométrique, avec empattements, chasse fixe, fichier déposé), densité, arrière-plan (animé, grille, dégradé, uni), suppression des animations |
| **Page de connexion** | mise en page centrée ou en deux panneaux, titre, sous-titre, texte du bouton, mention légale avec **acceptation obligatoire** en option, masquage de la version et de l'éditeur |
| **Console** | titre de l'onglet (`{page}`, `{name}`, `{short}`), pied du menu, **classification** affichée (ex. « C2 — Diffusion restreinte ») et sa couleur, bandeau d'information (information, attention, critique), libellé de chaque entrée du menu, CSS personnalisé |
| **Communications et rapports** | nom dans les notifications (Teams, Slack, webhooks), signature, éditeur et produit CEF pour le SIEM, émetteur MFA, sous-titre, pied de page et filigrane des rapports (la classification y figure aussi) |
| **Système de l'appliance** | nom au démarrage (GRUB), étiquette de l'invite du shell, description, mention légale avant connexion (console et SSH), visuels de démarrage |
| **Profils, domaines, historique** | libellé, noms d'hôte, historique des révisions avec restauration |

**Aperçu en direct.** L'aperçu montre la vraie console, rendue avec la marque en cours d'édition, avant tout enregistrement. Cinq vues :
- console ;
- page de connexion ;
- menu GRUB ;
- écran de démarrage ;
- terminal (bannière, accueil, invite).

**Lisibilité.** Le contraste de chaque couleur sur le fond est calculé selon WCAG 2.1. Une couleur peu lisible est signalée.

**Visuels de démarrage.** Le bouton « Générer depuis la marque » dessine le fond GRUB (1920 × 1080), le logo et le nom de l'écran de démarrage. Il utilise le logo, les couleurs et la police de la marque. S'ils manquent, ils sont dessinés à l'enregistrement : le système n'affiche jamais le nom d'une autre marque au démarrage. Vous pouvez aussi déposer vos propres images.

## 3. Sécurité

- **Fichiers déposés.** Chacun est contrôlé à la réception : type réel (signature binaire, pas l'extension), taille, dimensions. Les images de démarrage doivent être des PNG lisibles par GRUB (8 bits, RGB ou RGBA, non entrelacés). Chaque fichier est conservé sous son empreinte SHA-256.
- **SVG assainis.**
  - Seuls les éléments de dessin sont conservés.
  - Sont retirés : `script`, `foreignObject`, gestionnaires d'événements, liens externes, `url()` externes, `@import`, DOCTYPE et entités.
  - Le SVG est servi avec une politique de sécurité qui n'exécute rien.
- **CSS personnalisé.** Il est limité à 20 000 caractères. Sont interdits : `@import`, `expression()`, `javascript:`, `</style>`, et `url()` hors des éléments de la marque.
- **Valeurs envoyées au système.** Sur l'appliance, elles sont publiées dans un fichier lu ligne à ligne, **jamais exécuté**. Les caractères spéciaux du shell sont retirés deux fois : par le serveur puis par le script, qui s'exécute en root.
- **Droits et traçabilité.** Le rôle administrateur est requis. Chaque création, modification, activation, import, export, dépôt de fichier et retour arrière est inscrit dans le journal d'audit chaîné et signé.
- **Champs verrouillés par l'éditeur.** La liste `locked` du fichier de charte (ex. `vendor`, `copyright`, `cef_vendor`) est imposée : la console ne peut pas modifier ces champs.
- **Packs signés.** Ils sont signés par la clé Ed25519 du serveur. À l'import, la signature est vérifiée et le résultat indiqué. Un pack d'un autre serveur, ou non signé, est contrôlé comme un dépôt manuel : chaque fichier est vérifié de nouveau.
- **Aperçu encadré.** La console ne peut être encadrée que par elle-même, et seulement pour l'aperçu (`/?wlpreview`). Partout ailleurs, `frame-ancestors 'none'` s'applique.

## 4. Ligne de commande (serveur)

```bash
sudo sentinel-fim-server-setup brand                          # profils, actif marqué *
sudo sentinel-fim-server-setup brand export banque-a marque.json
sudo sentinel-fim-server-setup brand import marque.json --id banque-a --activate
sudo sentinel-fim-server-setup brand activate banque-a        # ou « base »
sudo sentinel-fim-server-setup brand sync                     # applique tout de suite au système
```

Ces commandes passent par l'API locale du serveur : boucle locale, jeton lisible par root seulement, et chaque usage est journalisé.

## 5. Système de l'appliance

Le profil actif est publié dans `/var/lib/sentinel-fim-server/branding/os/` (`brand.env` et images de démarrage).

**Application automatique.** Si l'habillage du système est installé (`sentinel-fim-server-setup branding apply`, fait à l'installation), l'unité `sentinel-fim-branding-sync.path` applique tout changement seule :
- menu GRUB : fond, nom des entrées, couleur de sélection ;
- écran de démarrage Plymouth : logo, nom, et initramfs reconstruit seulement si l'écran a changé ;
- bannières `/etc/issue` (couleurs dérivées de la marque) et `/etc/issue.net` ;
- message d'accueil ;
- invite du shell : étiquette et couleur ;
- nom d'hôte « pretty » et `/etc/sentinel-release`.

**Sans visuels de démarrage dans le profil** (pack importé en ligne de commande, par exemple), GRUB affiche un fond neutre et écrit lui-même le nom de la marque.

**Volontairement non modifiés :**
- `/etc/os-release`, le vrai nom d'hôte et les postes des agents ;
- les noms techniques des services, binaires et répertoires (`sentinel-fim-*`), qui restent stables pour l'exploitation, la supervision et les mises à jour.

Pour les renommer aussi, remplacez ces chaînes dans `packaging/` et `server/internal/saf/web/install/`, puis reconstruisez les paquets.

## 6. Recette

**Tests Go** (`whitelabel_test.go`) :
- assainissement SVG ;
- contrôle des fichiers ;
- parcours complet : création, dépôt, validation, profil par nom d'hôte, activation, thème, rapport, `brand.env`, export, import, retour arrière, persistance ;
- verrous de l'éditeur.

**Recette `e2e-appliance`, VM Ubuntu 24.04 :**
1. Import d'un pack et activation en ligne de commande.
2. Vérification de la console (`/api/brand`, thème, icône).
3. Vérification du système, appliqué par l'unité de synchronisation sans commande : bannières, accueil, invite, fond GRUB et logo Plymouth identiques au pack, initramfs.
4. Redémarrage filmé : le fond GRUB et le logo du pack doivent apparaître à l'écran.

**Recette arm64 :** import, activation, export signé, puis retour à la charte de base appliqué au système.

## 7. Modèle de commercialisation suggéré

| Offre | Contenu |
|---|---|
| Licence par actif surveillé / an | Serveur, agents, mises à jour, support |
| Option temps réel noyau | Capteur eBPF, mode blocage |
| Option conformité | Rapports PCI DSS / DORA / ISO / SWIFT, dossiers auditeur |
| Services | Intégration ServiceNow/Jira, profils sur mesure par application, accompagnement à l'audit |

Les composants open source étant gratuits, la valeur facturée repose sur le serveur, la console, l'agent d'analyse, la conformité, l'intégration et le support, qui sont propriétaires.

## 8. Obligations de licence (à respecter impérativement)

- **Ne jamais** présenter osquery, Tetragon ou Cilium comme vos produits, ni utiliser leurs noms ou logos pour désigner l'offre. Mentionner leur présence dans la documentation et la nomenclature (SBOM) est une **obligation**, et un argument de transparence pour les banques.
- Livrer les fichiers de `LICENSES/` (déjà inclus dans les paquets) et `THIRD_PARTY_NOTICES.md`.
- Programmes BPF et bpftool (GPL-2.0) : redistribués sans modification, source disponible (sous-modules `upstream/`). Ne pas les modifier sans publier vos modifications.
- osquery est utilisé sous la branche **Apache-2.0** de sa double licence.
- Polices déposées dans la console : n'utilisez que des polices dont vous détenez la licence de diffusion web.
- Faites valider ce montage par un conseil en propriété intellectuelle avant la première vente.

## 9. Cyber Resilience Act : le revendeur devient fabricant

Un revendeur qui met le produit sur le marché de l'Union sous son propre nom ou sa propre marque en devient le **fabricant**, avec toutes les obligations correspondantes (règlement (UE) 2024/2847, art. 21) :
- évaluation de la conformité de classe II ;
- gestion des vulnérabilités ;
- signalement de l'art. 14.

Voir [CRA.md](CRA.md). La charte porte les informations qu'il doit fournir. La console les publie dans `/.well-known/security.txt`, `/security/policy` et `/api/product/lifecycle` :

| Champ | Contenu |
|---|---|
| `legal_name`, `address`, `website` | fabricant (annexe II, point 1) |
| `security_contact` | point de contact unique pour les vulnérabilités (art. 13(17)) |
| `support_end` | fin de la période de support, `AAAA-MM`. Peut prolonger celle de l'éditeur (décembre 2031), jamais la raccourcir. |
| `eu_contact` | mandataire ou importateur dans l'Union |
| `docs_url` | documentation destinée à l'utilisateur |
| `doc_url` | déclaration UE de conformité (annexe II, point 6) |

## 10. Nom commercial

« Sentinel » est un terme très utilisé en cybersécurité (Microsoft Sentinel, SentinelOne). Avant de déposer ou d'exploiter **SENTINEL-AGENTIC-FIM**, faites réaliser une recherche d'antériorité de marque (INPI, EUIPO, USPTO) en classes 9 et 42. Le nom se change par la charte de base ou par un profil (sections 1 et 2).
