# Retour arrière d'un changement

Depuis n'importe quel événement de fichier, un administrateur peut défaire le changement. Le bouton **Restaurer** se trouve dans le panneau *Retour arrière* du détail de l'événement.

| Événement | Ce que fait l'agent |
|---|---|
| Fichier modifié | Remet la version précédente, **si le fichier n'a pas changé depuis** |
| Fichier supprimé | Le recrée avec sa version précédente et ses droits |
| Fichier créé | Le **met en quarantaine** : le fichier est déplacé dans `quarantine/` sous le répertoire de données de l'agent, accompagné de son chemin d'origine. L'opération est réversible. |

## D'où vient le contenu

Chaque version capturée (profils avec capture de contenu, fichiers jusqu'à la taille maximale des paramètres) est conservée en deux exemplaires :

- un **texte expurgé** des secrets, pour l'affichage et la différence ;
- une **copie exacte**, scellée (AES-256-GCM, clé dérivée de la clé du serveur). C'est elle que le retour arrière réécrit, au bit près : fins de ligne CRLF et secrets compris.

Le paramètre `no_rollback_copy` désactive cette copie exacte. Le retour arrière n'est alors plus possible.

## Garanties

| Garantie | Comment elle est assurée |
|---|---|
| Ordre authentifié | La commande est transmise dans la **politique signée** (Ed25519) de l'agent, avec l'empreinte SHA-256 du contenu à réécrire. Un contenu qui ne correspond pas à son empreinte est refusé. |
| Contenu protégé côté serveur | Dans la fiche de l'hôte, le contenu reste scellé. Il n'apparaît en clair que dans la politique signée et est effacé dès que l'agent a répondu. |
| Aucun changement plus récent écrasé | L'agent vérifie que le contenu actuel est encore celui de l'événement (ou que le fichier est toujours absent). Sinon il refuse et le dit. |
| Périmètre limité | Seuls les chemins couverts par un profil surveillé sont acceptés. Les chemins relatifs ou contenant `..`, les fichiers de l'agent et les fichiers sous verrou sont refusés (la protection restaure elle-même ses fichiers). |
| Écriture fiable | Sous Linux et macOS, écriture à côté du fichier puis renommage : jamais de fichier à moitié écrit. Propriétaire et droits sont conservés (CAP_CHOWN). Sous Windows, réécriture sur place : descripteur de sécurité, SACL d'audit et flux alternatifs conservés. |
| Gouvernance | Principe des quatre yeux quand il est actif ; journal d'audit à la demande et à l'exécution. |
| Traçabilité | L'écriture de l'agent est elle-même vue et rapportée par la surveillance : l'historique montre le changement, puis son retour arrière. |

## Limites

- Les **droits et attributs seuls** (chmod, ACL) ne sont pas restaurés : correction manuelle.
- Les **objets de base de données** et les **configurations d'équipements réseau** ne sont pas réécrits par la plateforme. Leur version précédente est affichée, pour que l'équipe propriétaire la réapplique.
- Un fichier dont la version précédente n'a pas été capturée ne peut pas être restauré : capture de contenu désactivée, fichier trop volumineux, ou modification antérieure à la surveillance.
- L'attribut setuid ou setgid d'un binaire restauré n'est pas remis : le service de l'agent l'interdit (`RestrictSUIDSGID`).

## API

```text
GET  /api/events/{id}/rollback   → possible, summary, reason, commands (état des demandes)
POST /api/events/{id}/rollback   → ordre transmis à l'agent (administrateur)
```
