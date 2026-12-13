# Signature des livraisons

Une banque refuse d'installer un agent non signé. Chaque livrable de SENTINEL-AGENTIC-FIM est donc signé par l'éditeur, Optimium Nexus LLC, avec le moyen qu'attend sa plateforme :

| Plateforme | Livrables | Signature | Vérification côté banque |
|---|---|---|---|
| Windows | `sentinel-fim-agent.exe` (seul, dans le zip, dans le MSI, dans le paquet serveur), `.msi` | **Authenticode** par **Azure Artifact Signing** | `Get-AuthenticodeSignature`, `signtool verify /pa`, GPO AppLocker / WDAC par éditeur |
| Linux | `.rpm` | **GPG** intégrée au paquet | `rpm --import sentinel-fim-release-key.asc` puis `rpm -K paquet.rpm` ; `gpgcheck=1` dans dnf |
| Linux | `.deb` | **GPG** intégrée (debsigs, rôle *origin*) | `debsig-verify` (politique ci-dessous) |
| Tous | `SHA256SUMS` (empreinte de chaque livrable) | **GPG** détachée (`SHA256SUMS.asc`) et **Sigstore** (`SHA256SUMS.sigstore.json`) | `gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS` |
| macOS | `sentinel-fim-agent-bin-darwin-arm64`, `-amd64` | **Developer ID Application** + exécution renforcée + **notarisation Apple** | `codesign -dv --verbose=4` (autorité *Developer ID Application: OPTIMIUM NEXUS LLC*) ; Gatekeeper contrôle la notarisation |
| Tous | chaque paquet | **provenance SLSA** (attestation GitHub) | `gh attestation verify <paquet> -R optimiumnexusllc/sentinel-agentic-fim` |

La signature est faite **à la construction**, par le workflow `release` : l'exécutable Windows est signé avant d'être placé dans le MSI, le zip et le paquet serveur, si bien que la console sert à son tour des agents signés. Le script [`tools/sign/sign.sh`](../tools/sign/sign.sh) applique chaque signature puis la **relit** : une signature absente ou invalide arrête la construction.

Aucune clé privée n'est dans le dépôt, et aucune ne doit transiter par un courriel, un ticket ou une conversation. Les moyens de signature sont des **secrets et variables GitHub** de l'environnement `livraison`, que seul l'administrateur du dépôt renseigne.

## 1. Choix retenus, et pourquoi

**Windows : Azure Artifact Signing** (anciennement *Trusted Signing*). Depuis juin 2023, les règles du CA/Browser Forum imposent que la clé d'un certificat de signature de code soit gardée dans un HSM ou un jeton matériel : un fichier `.pfx` exporté n'est plus délivrable. Azure Artifact Signing garde la clé dans un HSM FIPS 140-2 niveau 3 de Microsoft, renouvelle seul des certificats de courte durée, horodate chaque signature, et s'utilise depuis GitHub Actions **sans aucun secret stocké** (identité fédérée OIDC). Le niveau *Basic* couvre 5 000 signatures par mois, pour un abonnement mensuel modeste (tarif sur la page Azure). Il exige la validation de l'identité de l'organisation : une société des États-Unis ou du Canada justifiant de trois ans d'existence, ce qui est le cas d'Optimium Nexus LLC.

Solutions de repli si la validation échoue : certificat dans un HSM en ligne (DigiCert KeyLocker, SSL.com eSigner), utilisable par jsign ; un ancien certificat `.pfx` reste accepté (`SAF_SIGN_PFX_B64`).

**Linux : une clé GPG de l'éditeur**, générée **sur un poste de l'éditeur**, jamais ailleurs.

**macOS : le programme Apple Developer** (organisation, 99 USD par an, numéro D-U-N-S requis), un certificat *Developer ID Application* et une clé API App Store Connect pour la notarisation. La signature et la notarisation se font sur un exécuteur macOS, avec les outils d'Apple (`codesign`, `notarytool`), aux seules étiquettes `v*` : un exécuteur macOS coûte cher.

## 2. Windows : Azure Artifact Signing

Dans le portail Azure, avec un compte de l'organisation :

1. **Créer le compte de signature** : ressource *Artifact Signing Account*, région proche (ex. *West Europe* : point d'accès `https://weu.codesigning.azure.net/`), niveau *Basic*.
2. **Valider l'identité** : *Identity validation* → *New identity* → *Public* → *Organization*, avec les justificatifs de la société. Compter quelques jours ouvrés.
3. **Créer le profil de certificat** : *Certificate profiles* → *Create* → *Public Trust*, rattaché à l'identité validée. Nom conseillé : `sentinel-fim`.
4. **Créer l'identité de GitHub** : Microsoft Entra ID → *App registrations* → *New registration* (`github-sentinel-fim-signature`). Puis *Certificates & secrets* → *Federated credentials* → *GitHub Actions deploying Azure resources* :
   - organisation `optimiumnexusllc`, dépôt `sentinel-agentic-fim` ;
   - type d'entité **Environment**, nom **`livraison`**.

   Le sujet obtenu est `repo:optimiumnexusllc/sentinel-agentic-fim:environment:livraison`.
5. **Donner le droit de signer, et lui seul** : sur le **profil de certificat**, *Access control (IAM)* → rôle *Artifact Signing Certificate Profile Signer* (ancien nom : *Trusted Signing Certificate Profile Signer*) → l'application créée.
6. **Renseigner GitHub** (Settings → Environments → `livraison` → *Environment variables*) :

   | Variable | Valeur |
   |---|---|
   | `AZURE_TENANT_ID` | identifiant de l'annuaire Entra ID |
   | `AZURE_CLIENT_ID` | identifiant de l'application (étape 4) |
   | `SAF_AZSIGN_ENDPOINT` | point d'accès du compte, ex. `https://weu.codesigning.azure.net/` |
   | `SAF_AZSIGN_ACCOUNT` | nom du compte de signature |
   | `SAF_AZSIGN_PROFILE` | nom du profil de certificat |

   Ce ne sont pas des secrets : sans l'identité fédérée de ce dépôt, ils ne permettent rien.

À la construction suivante, le journal du workflow affiche `Authenticode : Azure Artifact Signing (compte/profil)` et chaque fichier `signé Authenticode`. Le workflow utilise [jsign](https://github.com/ebourg/jsign) 7.6, téléchargé et contrôlé par son empreinte SHA-256.

## 3. Linux : clé GPG de l'éditeur

Sur un poste de confiance de l'éditeur (idéalement hors ligne) :

```bash
gpg --quick-gen-key "OPTIMIUM NEXUS LLC (signature des livraisons SENTINEL-AGENTIC-FIM) <contact@optimiumnexusllc.com>" rsa4096 sign 3y
FPR=$(gpg --list-secret-keys --with-colons contact@optimiumnexusllc.com | awk -F: '/^fpr/{print $10; exit}')
gpg --output revocation-sentinel-fim.asc --gen-revoke "$FPR"      # à garder hors ligne, au coffre
gpg --armor --export "$FPR" > sentinel-fim-release-key.asc         # clé publique, à publier
```

RSA 4096 reste lisible par les `rpm` les plus anciens encore en production (RHEL 7 et 8). Puis, depuis ce même poste, avec la CLI GitHub :

```bash
gpg --armor --export-secret-keys "$FPR" | gh secret set SAF_GPG_PRIVATE_KEY --env livraison -R optimiumnexusllc/sentinel-agentic-fim
gh secret set SAF_GPG_PASSPHRASE --env livraison -R optimiumnexusllc/sentinel-agentic-fim   # saisie masquée
```

Publier l'empreinte `$FPR` sur le site de l'éditeur et dans [SECURITY.md](../SECURITY.md) : la banque compare l'empreinte de la clé reçue avec celle publiée par un autre canal.

### Vérification par la banque

```bash
# empreintes de tous les livrables
gpg --import sentinel-fim-release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS

# rpm (RHEL, Rocky, Alma, SUSE)
sudo rpm --import sentinel-fim-release-key.asc
rpm -K sentinel-fim-agent-*.rpm          # « digests signatures OK »

# deb (Debian, Ubuntu) : politique debsig-verify, une fois
ID=$(gpg --with-colons --show-keys sentinel-fim-release-key.asc | awk -F: '/^pub/{print $5; exit}')
sudo mkdir -p /usr/share/debsig/keyrings/$ID /etc/debsig/policies/$ID
gpg --dearmor < sentinel-fim-release-key.asc | sudo tee /usr/share/debsig/keyrings/$ID/debsig.gpg >/dev/null
sudo tee /etc/debsig/policies/$ID/sentinel-fim.pol >/dev/null <<POL
<?xml version="1.0"?>
<!DOCTYPE Policy SYSTEM "https://www.debian.org/debsig/1.0/policy.dtd">
<Policy xmlns="https://www.debian.org/debsig/1.0/">
  <Origin Name="Optimium Nexus" id="$ID" Description="SENTINEL-AGENTIC-FIM"/>
  <Selection><Required Type="origin" File="debsig.gpg" id="$ID"/></Selection>
  <Verification MinOptional="0"><Required Type="origin" File="debsig.gpg" id="$ID"/></Verification>
</Policy>
POL
debsig-verify sentinel-fim-agent_*.deb   # « Verified package from 'SENTINEL-AGENTIC-FIM' »
```

## 4. macOS : Developer ID et notarisation

1. **Adhérer au programme Apple Developer** en tant qu'organisation (Optimium Nexus LLC), avec le titulaire du compte (*Account Holder*).
2. **Créer le certificat** *Developer ID Application* : sur un Mac, Trousseau d'accès → Assistant de certification → *Demander un certificat à une autorité*, puis developer.apple.com → *Certificates* → *Developer ID Application*, et l'importer. L'exporter au format `.p12` avec un mot de passe fort.
3. **Créer la clé de notarisation** : App Store Connect → *Users and Access* → *Integrations* → *App Store Connect API* → *Team Keys*, rôle *Developer*. Télécharger le `.p8` (une seule fois possible), noter le *Key ID* et l'*Issuer ID*.
4. **Renseigner GitHub** (environnement `livraison`) :

   ```bash
   R=optimiumnexusllc/sentinel-agentic-fim
   base64 -i DeveloperID.p12 | gh secret set SAF_APPLE_DEVID_P12_B64 --env livraison -R $R
   gh secret set SAF_APPLE_DEVID_P12_PASS --env livraison -R $R
   base64 -i AuthKey_XXXXXXXXXX.p8 | gh secret set SAF_APPLE_NOTARY_KEY_P8_B64 --env livraison -R $R
   gh variable set SAF_APPLE_TEAM_ID --env livraison -R $R --body "TEAMID"          # 10 caractères
   gh variable set SAF_APPLE_NOTARY_KEY_ID --env livraison -R $R --body "XXXXXXXXXX"
   gh variable set SAF_APPLE_NOTARY_ISSUER_ID --env livraison -R $R --body "uuid-de-l-emetteur"
   ```

   Puis effacer les fichiers `.p12` et `.p8` du poste, ou les ranger au coffre.

Le travail `macos-sign` du workflow construit les deux agents, les signe avec l'exécution renforcée et l'horodatage Apple, les fait notariser, et le paquet serveur reprend ces binaires tels quels. Un binaire nu ne peut pas recevoir le ticket de notarisation (*stapling*) : Gatekeeper le vérifie en ligne au premier lancement. L'installateur `macos.sh` télécharge par `curl`, qui ne pose pas d'attribut de quarantaine.

## 5. Environnement GitHub `livraison`

Le workflow `release` déclare l'environnement `livraison` ; GitHub le crée à la première exécution. Dans *Settings → Environments → livraison* :

- *Deployment branches and tags* : **Selected branches and tags**, règles `main` et `v*`. Les secrets de signature ne sont alors servis à aucune autre branche, ni à une demande de fusion.
- Ne pas ajouter de *Required reviewers* : chaque push sur `main` attendrait une approbation. Pour une approbation manuelle des seules publications, créer plutôt un second environnement réservé aux étiquettes.

## 6. Rendre la signature obligatoire

Une fois tous les moyens en place, créer la variable de dépôt `SAF_SIGN_REQUIRED` = `1` (*Settings → Secrets and variables → Actions → Variables*). Une construction d'étiquette `v*` dont un livrable n'est pas signé échoue alors au lieu de publier. Les constructions de `main` restent tolérantes.

Les notes de chaque publication contiennent une section **Signatures** qui dit ce qui a été signé, et par quel moyen.

## 7. Essai local

```bash
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-gen-key "Essai <essai@example.invalid>" rsa3072 sign 1d
openssl req -x509 -newkey rsa:3072 -nodes -keyout k.pem -out c.pem -days 1 -subj "/CN=Essai" -addext extendedKeyUsage=codeSigning
openssl pkcs12 -export -inkey k.pem -in c.pem -out essai.pfx -passout pass:essai
SAF_GPG_KEY_ID=$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr/{print $10; exit}') \
SAF_SIGN_PFX=essai.pfx SAF_SIGN_PASS=essai SAF_SIGN_TSA=none SAF_SIGN_REQUIRED=1 \
  packaging/native/build-native-agent.sh /tmp/agents-signes
osslsigncode verify -in /tmp/agents-signes/sentinel-fim-agent-*-x64.msi -CAfile c.pem
```

Il faut `rpm`, `debsigs`, `osslsigncode` et `wixl` (paquets Ubuntu). `SAF_SIGN_TSA=none` signe sans horodatage : réservé aux essais.
