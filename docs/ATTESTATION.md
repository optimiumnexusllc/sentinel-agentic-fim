# Attestation TPM 2.0 et mesures IMA

Un FIM fait confiance à l'hôte qu'il surveille. Un attaquant qui contrôle le noyau ou la chaîne de démarrage (bootkit, rootkit) peut donc lui mentir. L'attestation fait témoigner le **TPM** de l'hôte, une puce que le système d'exploitation ne peut pas falsifier.

## Ce qui est attesté

| Registre | Contenu mesuré |
|---|---|
| PCR 0 à 7 (SHA-256) | Micrologiciel, options ROM, chargeur de démarrage, noyau et paramètres de démarrage |
| PCR 10 (SHA-1) | Tout ce que le noyau mesure au titre d'**IMA** (Integrity Measurement Architecture) : exécutables, bibliothèques, modules, scripts selon la politique IMA de l'hôte |

## Déroulement

1. Le serveur envoie un **nonce** aléatoire à l'agent, par une commande signée. L'envoi est périodique (paramètre *Attestation TPM… toutes les N heures*) ou immédiat (bouton **Attester maintenant** de la fiche de l'hôte).
2. À sa première utilisation, l'agent crée une **clé d'attestation** (ECC P-256, sous la clé d'endossement, persistée en `0x81015AF0`). Il obtient ensuite du TPM une **citation** des registres qui inclut le nonce, et il joint le journal IMA du noyau (`/sys/kernel/security/ima/ascii_runtime_measurements`).
3. Le serveur vérifie, avec la seule bibliothèque standard, les points suivants :
   - la structure `TPMS_ATTEST` : valeur magique, citation, **nonce**, qui écarte le rejeu ;
   - la **signature** avec la clé d'attestation épinglée à la première attestation ;
   - l'empreinte des valeurs des registres, qui doit être celle de la citation ;
   - le **rejeu du journal IMA**, qui doit redonner exactement le PCR 10 cité ;
   - les registres de démarrage, comparés à ceux de l'attestation précédente ;
   - chaque fichier mesuré, comparé aux empreintes malveillantes connues et aux provenances (SBOM, Sigstore, empreintes de confiance).

Le code de vérification est testé contre un TPM logiciel (swtpm) et les tpm2-tools.

## Alertes

| Situation | Sévérité |
|---|---|
| Citation invalide (signature, nonce, valeurs) | critique |
| **Journal IMA altéré** (ne se rejoue pas sur le PCR 10) | critique |
| **Programme malveillant exécuté** (mesure IMA d'une empreinte connue) | critique, T1204.002 (une fois par fichier) |
| Réponse sans demande correspondante | haute |
| **Clé d'attestation changée** (TPM remplacé ou réinitialisé, ou hôte usurpé) | haute |
| **Chaîne de démarrage modifiée** (PCR 0 à 7) | haute |

La fiche de l'hôte (onglet de l'agent) affiche le résultat, le TPM, l'empreinte de la clé, l'état de la chaîne de démarrage, le rejeu IMA et les programmes mesurés sans provenance connue. Après un remplacement de carte mère confirmé, **Réépingler la clé** fait oublier la clé ; l'opération passe par le principe des quatre yeux quand il est actif.

## Prérequis sur l'hôte

- TPM 2.0 accessible par `/dev/tpmrm0` et paquet `tpm2-tools`.
- IMA actif pour le rejeu du PCR 10, par exemple `ima_policy=tcb` ou une politique adaptée. Sans IMA, seule la chaîne de démarrage est attestée.
- Un TPM dont la banque SHA-1 est inactive est cité sur la banque SHA-256 : le rejeu IMA est alors marqué « non vérifiable ».

## Limites

- La clé d'attestation est **épinglée à la première attestation** (confiance au premier usage). Le certificat d'endossement du fabricant n'est pas encore vérifié.
- Windows et macOS ne sont pas attestés (Linux uniquement).
