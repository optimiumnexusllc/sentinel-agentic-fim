# Réduction du bruit apprise

Un FIM qui alerte sur tout finit ignoré. La plateforme apprend les changements récurrents et bénins de chaque parc, puis les **propose**. Rien n'est rendu muet par la machine seule.

## Apprentissage

Toutes les heures, les événements en mémoire sont regroupés en habitudes. Une habitude réunit trois éléments :

- le même **chemin normalisé** : nombres, empreintes, dates et suffixes de rotation sont remplacés par `*`, si bien que `sess-20261212-0f3a9b2c.dat` devient `sess-*-*.dat` ;
- le même **programme** ;
- la même **action**.

Une habitude est **proposée** quand toutes ces conditions sont remplies :

| Critère | Valeur |
|---|---|
| Occurrences | 20 au moins |
| Jours distincts | 5 au moins |
| Incident confirmé | Aucun, sur aucune occurrence (alerte résolue comme incident) |
| Nature | Majoritairement bénigne (autorisée, supprimée par règle ou close en faux positif) **ou** régulière (80 % des occurrences sur les 3 heures les plus chargées de la journée) |

## Gouvernance

- Un analyste **approuve** ou **rejette** chaque proposition (Configuration → Réduction du bruit). L'approbation passe par le principe des quatre yeux quand il est actif. Chaque décision est inscrite au journal d'audit.
- Une habitude approuvée abaisse de **20 points** le risque des événements correspondants, avec l'explication : « Habitude apprise et approuvée (analyste) : chemin par programme, N fois sur D jours ».
- Un incident confirmé sur l'une de ses occurrences **retire** l'habitude : elle redevient une proposition, avec la mention « système (incident confirmé) ».

## Ce qui n'est jamais abaissé

- Les écritures d'un **interpréteur** ou d'un outil réseau (shell, python, curl…), ou d'un programme inconnu.
- La **suppression** d'un fichier de criticité 4.
- Les **empreintes malveillantes** connues, les **rançongiciels**, les opérations **bloquées**.
- Les événements porteurs d'un **constat de sécurité** élevé ou critique (SUID, lien redirigé, binaire non signé…).
- Les lectures de fichiers sensibles.

L'abaissement réduit le score ; il ne supprime pas l'événement. Celui-ci reste dans l'historique et dans les rapports.

## API

```text
GET  /api/habits?status=proposed|approved|rejected
POST /api/habits/learn
POST /api/habits/{id}/decision   {"decision": "approve" | "reject" | "reset"}
```
