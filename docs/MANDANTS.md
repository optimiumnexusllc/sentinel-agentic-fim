# Mandants (fournisseur de services, MSSP)

Un prestataire de services de sécurité peut exploiter une seule plateforme pour plusieurs banques. Un **mandant** est un ensemble de groupes d'hôtes (par exemple `banque-a`, `banque-a-dmz`). Un compte limité à un mandant ne voit que ces groupes.

## Mise en place

1. Enrôler les hôtes de chaque banque dans des groupes qui lui sont propres. Les secrets d'enrôlement sont liés à un groupe.
2. Dans Paramètres → Utilisateurs, renseigner le champ **Mandant** du compte (rôle auditeur ou analyste).

## Garanties

| Garantie | Mécanisme |
|---|---|
| **Refus par défaut** | Un compte de mandant n'atteint que les routes qui filtrent par mandant. Toute autre fonction répond 403 : tableau de bord global, paramètres, règles, profils, utilisateurs, déploiement, journal d'audit, conformité, MCP, etc. |
| **Listes filtrées** | Alertes, événements (y compris l'archive) et hôtes : seuls ceux des groupes du mandant sont renvoyés. |
| **Existence non divulguée** | Une alerte, un événement ou un hôte d'un autre mandant répond 404, en lecture comme en action (statut, affectation, note). |
| **Pas d'administration** | Le rôle administrateur est refusé à un compte de mandant. L'administration de la plateforme reste au prestataire. |
| **Traçabilité** | Toute modification du mandant d'un compte est inscrite au journal d'audit. |

Le test `TestTenantIsolation` vérifie ces garanties à chaque intégration continue :

- les listes ne contiennent rien d'un autre mandant ;
- les objets d'un autre mandant répondent 404 ;
- **chaque route** de l'API hors liste autorisée, plus d'une centaine relevées directement dans le code, répond 403 à un compte de mandant.

## Console

Un compte de mandant n'affiche que les pages Alertes, Événements et Parc surveillé. Toute autre adresse le ramène aux alertes.

## Limites

Les données des mandants partagent le même serveur et le même stockage chiffré : l'isolement est logique, pas physique. Pour un cloisonnement physique, déployez une plateforme par banque ; le déploiement tout-en-un le permet en quelques minutes.
