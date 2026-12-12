# Campagnes de changement

Quand un même contenu (même SHA-256) apparaît sur plusieurs hôtes, la plateforme regroupe les événements en une **campagne** et l'évalue dans son ensemble.

## Justification d'une copie

Une copie est **justifiée** sur un hôte quand l'une de ces conditions est remplie :

- un changement approuvé couvre la modification ;
- le contenu est celui d'un commit Git de référence ([Dérive Git](DERIVE-GIT.md)) ;
- le fichier est identique à celui livré par son paquet (dpkg, rpm) ;
- la signature Authenticode est valide ;
- la provenance est connue (SBOM, Sigstore : voir [Provenance](PROVENANCE.md)) ;
- l'empreinte est de confiance.

## Statuts

| Statut | Situation | Effet sur chaque copie non justifiée |
|---|---|---|
| Déploiement justifié | Toutes les copies sont justifiées | Aucun |
| Déploiement en partie hors périmètre | Au moins une copie justifiée, d'autres non | −10, avec la justification trouvée ailleurs (« srv-app-01 : changement CHG-77 ») : probablement le même déploiement, fait hors de son périmètre ou de sa fenêtre |
| Diffusion inexpliquée | Aucune justification, moins de trois hôtes dans l'heure | Mention de la campagne dans les raisons |
| **Propagation** | Aucune justification, **trois hôtes ou plus en moins d'une heure** | +25, sévérité au moins **haute**, MITRE **T1570** (Lateral Tool Transfer) |

Exemples :

- un web shell déposé sur trois frontaux en dix minutes est une propagation ;
- une mise à jour de paquet sur tout le parc est un déploiement justifié ;
- une configuration poussée sous changement sur un serveur et recopiée à la main sur un autre est un déploiement en partie hors périmètre.

## Fonctionnement

| Élément | Règle |
|---|---|
| Événements pris en compte | Créations et modifications avec une empreinte, sur des hôtes réels. Les contrôles de dérive (références, Git) et les contenus malveillants connus, déjà traités, sont exclus. |
| Seuil | Un contenu vu sur un seul hôte reste candidat 24 heures. La campagne naît au deuxième hôte. |
| Durée de vie | Une campagne regroupe les copies vues dans les 24 heures qui suivent la dernière ; elle est conservée 90 jours. |
| Console | Opérations → Campagnes de changement : filtres par statut, détail des hôtes avec leur justification, lien vers les événements du contenu (recherche par empreinte). |
| API | `GET /api/campaigns?status=propagation`, `GET /api/campaigns/{id}` |
