# Preuve à long terme de l'archive d'événements

Chaque segment quotidien d'événements est scellé dès la fin de la journée UTC. Le sceau contient l'empreinte SHA-256 du segment et l'empreinte du sceau précédent : l'ensemble forme une chaîne. La plateforme ajoute trois garanties, chacune indépendante des deux autres.

| Garantie | Ce qu'elle prouve | Résiste à |
|---|---|---|
| **Signature Ed25519** | Le sceau a été émis par cette plateforme | Un tiers sans la clé |
| **Signature SLH-DSA-SHA2-128s** (FIPS 205) | Même chose, avec une signature qui repose sur SHA-256 seul | Un adversaire disposant d'un ordinateur quantique (« récolter maintenant, falsifier plus tard ») |
| **Jeton d'horodatage RFC 3161** | Le sceau existait à la date certifiée par une autorité tierce | Un administrateur qui réécrit l'archive, la signe à nouveau et l'antidate |

Les archives bancaires sont conservées dix ans et plus (DORA, LCB-FT, PCI DSS 10.5.1). À cet horizon, Ed25519 seul ne suffit pas, d'où la signature SLH-DSA. Celle-ci est lente (environ 0,3 s) et volumineuse (7 856 octets), ce qui convient à un sceau par jour.

## Mise en œuvre

**SLH-DSA.** Le code est écrit avec la seule bibliothèque standard (`server/internal/slhdsa`). Il est validé contre les vecteurs officiels du NIST (ACVP) pour :

- la génération de clés ;
- la signature interne et externe « pure » ;
- les variantes déterministe et aléatoire.

La clé est générée au premier démarrage dans `keys/signing-slhdsa-sha2-128s.pem` (mode 600) et répliquée vers le serveur de secours comme les autres clés. Contexte de signature : `saf-seal-v1`. Le message signé est l'empreinte du sceau, en hexadécimal.

**Horodatage.** Le client RFC 3161 (`server/internal/tsp`) envoie une requête avec nonce et demande le certificat de l'autorité. Il vérifie ensuite :

- la signature CMS du jeton (RSA, ECDSA, Ed25519 ; SHA-256/384/512) ;
- l'empreinte du contenu ;
- le nonce, contre le rejeu ;
- si une racine est configurée, la chaîne jusqu'à cette racine avec l'usage `timeStamping`.

Le client est testé contre `openssl ts`, et les jetons qu'il accepte sont aussi acceptés par `openssl ts -verify`.

## Configuration

Dans **Paramètres**, deux champs règlent l'horodatage :

- **Autorité d'horodatage RFC 3161 (URL)** : celle d'un prestataire qualifié eIDAS ou de l'autorité interne de la banque, par exemple `http://horodatage.banque.local/tsr`. Le protocole HTTP simple est admis : le jeton est signé.
- **Certificat racine de l'autorité (PEM)** : sans lui, le jeton est vérifié mais l'autorité est affichée comme « non reconnue ».

Les sceaux non horodatés sont soumis toutes les dix minutes, trente au plus par passage. Le bouton **Horodater maintenant** (Journal d'audit) déclenche l'envoi tout de suite. Les jetons sont conservés dans `seal-timestamps.jsonl`.

## Vérification

**Dans la console**, sous Journal d'audit → Sceaux → Vérifier, chaque jour affiche :

| Colonne | Valeurs |
|---|---|
| Statut | intègre, altéré, manquant, purgé (rétention), chaîne rompue, signature invalide |
| Post-quantique | valide, absente (sceaux antérieurs), invalide |
| Horodatage | reconnu, valide mais autorité non reconnue, non horodaté, invalide ; avec la date certifiée |

**Hors de la plateforme**, par l'auditeur. Le bouton **Exporter pour l'auditeur** produit `sceaux-archive.json` (sceaux, jetons, clés publiques). L'outil livré avec le serveur le vérifie :

```bash
sentinel-fim-sealverify -segments /var/lib/sentinel-fim/db/events -tsa-ca racine-horodatage.pem \
  -ed25519 cle-publique.pem -slhdsa <clé publique hexadécimale> sceaux-archive.json
```

Les options `-ed25519` et `-slhdsa` imposent des clés obtenues par une source indépendante : les empreintes affichées dans la console, ou le dossier de recette. Une exportation falsifiée avec d'autres clés est alors écartée. Le code de retour est non nul dès qu'un sceau échoue.

La recette `tools/e2e/seals-tsa.sh`, exécutée à chaque intégration continue, suit ces étapes :

1. monte une autorité `openssl ts` ;
2. horodate deux sceaux ;
3. vérifie l'export hors plateforme ;
4. altère un segment et contrôle que l'outil comme la console le détectent.
