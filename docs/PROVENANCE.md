# Provenance logicielle : SBOM et Sigstore

Un FIM classique sait qu'un binaire a changé. Il ne sait pas si le nouveau binaire est celui que la chaîne d'intégration de la banque a produit. La plateforme le sait quand on lui donne deux types de documents :

- les **nomenclatures logicielles** (SBOM) ;
- les **signatures Sigstore** produites par les pipelines.

## Ce qui est importé

| Document | Formats | Ce qui est retenu |
|---|---|---|
| SBOM | CycloneDX 1.2+ (JSON), SPDX 2.2+ (JSON) | Chaque composant ou fichier qui porte un SHA-256 : nom, version, fournisseur, purl |
| Paquet Sigstore | `cosign sign-blob --bundle` (signature d'artefact), `cosign attest` ou attestation GitHub/GitLab (provenance SLSA v0.2 et v1, in-toto) | L'empreinte de chaque artefact signé, l'identité du pipeline, l'émetteur OIDC, le dépôt source et le commit, le numéro d'entrée dans le journal Rekor |

L'import se fait dans la console (Réputation des empreintes → Provenance logicielle) ou par l'API :

```bash
curl -X POST "https://fim.banque.local/api/provenance?name=api-paiement-4.2.1" \
  -H 'X-SAF-Request: 1' -b session.txt --data-binary @api-paiement.sigstore.json
```

Un pipeline peut pousser automatiquement sa SBOM et sa signature à chaque livraison.

## Vérification d'un paquet Sigstore

La vérification se fait hors ligne, sans appel à l'extérieur. Le code n'utilise que la bibliothèque standard. Il est validé contre un vrai paquet de l'instance publique (provenance npm construite par GitHub Actions) et contre une instance privée de test. Il contrôle :

1. **le certificat du signataire** : émis par une autorité Fulcio de la racine de confiance, valide à la date d'inscription au journal, usage « signature de code » ;
2. **la signature** : celle de l'empreinte de l'artefact ou de l'enveloppe DSSE de l'attestation ;
3. **le journal de transparence** : l'horodatage signé (SET) de Rekor, avec une clé de la racine de confiance, et la cohérence de l'entrée avec ce qui a été signé ;
4. **l'identité** : l'émetteur OIDC et l'identité du certificat (URI du workflow, e-mail) doivent figurer dans la politique.

Les preuves d'inclusion Merkle et les SCT du journal des certificats ne sont pas vérifiées. L'horodatage signé du journal suffit à dater la signature.

## Paramètres

| Paramètre | Rôle |
|---|---|
| Pipelines autorisés à signer | Une ligne par identité : émetteur OIDC, un espace, puis l'expression de l'identité (ancrée au début et à la fin). Exemple : `https://token.actions.githubusercontent.com https://github\.com/banque/api/\.github/workflows/release\.yml@refs/tags/.*` |
| Racine de confiance privée | Le `trusted_root.json` d'une instance Sigstore interne (Fulcio et Rekor de la banque). Vide : instance publique, dont la racine est livrée avec le serveur. |
| Clés de signature déclarées | Pour les signatures par clé (`cosign sign-blob --key`) : `nom: <indice>` puis la clé publique PEM. |
| Répertoires où un binaire doit avoir une provenance | Motifs, par exemple `/opt/paiement/**` ou `C:\Program Files\Banque\**`. |

Un paquet refusé (identité hors politique, autorité inconnue, signature ou journal invalide) n'est pas importé, et le refus est inscrit au journal d'audit.

## Effet sur les événements

| Situation | Effet |
|---|---|
| Contenu signé par un pipeline autorisé | « Contenu de provenance vérifiée : signé par … (Sigstore, journal n° …) », ou « construit par … depuis dépôt@commit » ; −15 au risque |
| Contenu déclaré dans une SBOM | « déclaré dans la nomenclature logicielle « … » : composant version » ; −15 |
| Programme auteur de provenance connue | Mention dans les raisons |
| Binaire sans provenance dans un répertoire qui l'exige | Binaire repéré à son extension ou à ses droits d'exécution : +20 |
| Empreinte malveillante connue | Prioritaire : la provenance n'atténue rien |

Une signature vérifiée l'emporte sur une simple déclaration de SBOM pour la même empreinte. Le retrait d'un document retire ses empreintes, avec le principe des quatre yeux quand il est actif.
