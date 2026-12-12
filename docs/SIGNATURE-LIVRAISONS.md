# Signature et provenance des livraisons

Chaque construction des paquets, sur `main` et pour chaque version, produit des preuves vérifiables par la banque avant installation.

| Preuve | Contenu | Vérification |
|---|---|---|
| `SHA256SUMS` | Empreintes de tous les paquets | `sha256sum -c SHA256SUMS` |
| `SHA256SUMS.sigstore.json` | Signature **Sigstore sans clé** des empreintes. Elle est faite par l'identité OIDC du workflow `release.yml` de ce dépôt, inscrite au journal de transparence Rekor. | `cosign verify-blob --bundle SHA256SUMS.sigstore.json --certificate-identity-regexp '^https://github.com/optimiumnexusllc/sentinel-agentic-fim/.github/workflows/release.yml@' --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS` |
| Attestation de provenance **SLSA** de chaque paquet | Dépôt, commit, workflow et exécution qui l'ont produit | `gh attestation verify <paquet> -R optimiumnexusllc/sentinel-agentic-fim` |
| Signature **Authenticode** des MSI et EXE | Quand le certificat de signature de code est fourni (secrets `SAF_SIGN_PFX_B64` et `SAF_SIGN_PASS`), avec horodatage | Propriétés du fichier sous Windows ; `osslsigncode verify` |

La plateforme elle-même vérifie le paquet `SHA256SUMS.sigstore.json` : il s'importe dans *Réputation des empreintes → Provenance logicielle*. Il faut pour cela autoriser l'identité `https://token.actions.githubusercontent.com https://github\.com/optimiumnexusllc/sentinel-agentic-fim/\.github/workflows/release\.yml@.*` dans les paramètres Sigstore. Les binaires de l'agent déployés sur le parc sont alors reconnus comme de provenance vérifiée.

**Prérequis encore à la charge de l'éditeur** :

- le certificat de signature de code Windows (EV recommandé) ;
- la notarisation Apple de l'agent macOS, qui demande un compte développeur Apple.

Tant que ces éléments manquent, les paquets restent vérifiables par Sigstore et SLSA.
