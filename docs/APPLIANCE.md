# Appliance tout-en-un : agents joints d'office, démarrage automatique, habillage du système

Version 1.8.0. Ce document complète [DEPLOIEMENT.md](DEPLOIEMENT.md) pour les paquets
`sentinel-agentic-fim-server-<version>-linux-amd64.tar.gz` et `…-linux-arm64.tar.gz`.

## 1. Installation en une commande

```bash
tar xzf sentinel-agentic-fim-server-1.8.0-linux-amd64.tar.gz
cd sentinel-agentic-fim-server-1.8.0-linux-amd64
sudo ./install.sh --public-host fim.banque.local --env-label PRODUCTION
```

L'installeur fait tout, dans l'ordre :

1. Il vérifie l'intégrité du paquet et passe les pré-contrôles.
2. Il installe le serveur, la console, les agents et la sauvegarde quotidienne.
3. Il démarre le serveur et vérifie qu'il répond.
4. Il **installe l'agent sur le serveur lui-même et le joint** au premier groupe, ou au groupe indiqué par `--agent-group`. Le serveur est ainsi surveillé dès la première minute.
5. Il **habille le système** (§4).

Sur une machine déjà installée, la même commande **met à jour** : sauvegarde préalable, puis retour automatique à la version précédente si la nouvelle ne démarre pas. Les choix faits à l'installation sont conservés : agent local, habillage, étiquette d'environnement.

| Option | Effet |
|---|---|
| `--agent-group G` | groupe de l'agent du serveur |
| `--no-local-agent` | n'installe pas l'agent sur le serveur |
| `--branding full` (défaut) · `minimal` · `none` | habillage complet, sans le démarrage (GRUB, Plymouth), ou aucun |
| `--env-label TEXTE` | étiquette d'environnement de l'invite et de l'accueil (`PRODUCTION` en rouge, `RECETTE` en orange, autre en bleu) |
| `--grub-timeout N` | affiche le menu GRUB N secondes (sinon réglage existant conservé) |

## 2. Démarrage automatique, même après un redémarrage

Rien à faire : tout est en service **systemd activé au démarrage**.

| Service | Rôle | Au démarrage | Après une panne |
|---|---|---|---|
| `sentinel-fim-server` | serveur, console, API | activé (`multi-user.target`) | relancé (`Restart=always`, 20 tentatives / 10 min) |
| `sentinel-fim-agent` | agent du serveur | activé | relancé (`Restart=always`) |
| `sentinel-fim-backup.timer` | sauvegarde quotidienne | activé | — |
| `sentinel-fim-welcome.timer` | état affiché à la connexion | activé | — |

Vérification :

```bash
systemctl is-enabled sentinel-fim-server sentinel-fim-agent   # enabled enabled
sudo sentinel-fim-server-setup status                          # code de retour 0 si sain (supervision)
```

La recette `e2e-appliance` le prouve sur une **vraie machine virtuelle Ubuntu 24.04 qui redémarre**. Après le redémarrage, le serveur répond, l'agent du serveur est de nouveau en ligne et le message d'accueil est actualisé, sans aucune action.

Sous Windows, l'agent est un service automatique avec redémarrage sur échec, protégé contre l'arrêt.

## 3. Déployer et joindre les agents

**Le serveur.** Il est joint d'office par l'installeur. Pour le refaire : `sudo sentinel-fim-server-setup agent-join`.

**Machines Linux, par SSH, depuis le serveur.**

```bash
sudo sentinel-fim-server-setup deploy --group production admin@srv-app-01 admin@srv-app-02
sudo sentinel-fim-server-setup deploy --group production --parallel 10 --ssh-key /root/.ssh/deploy_ed25519 --hosts serveurs.txt
```

- **Cibles** : `[utilisateur@]hôte[:port]`, une par ligne dans le fichier ; les commentaires `#` sont permis.
- **Droits** : l'utilisateur doit être root, ou avoir `sudo` sans mot de passe.
- **Secret** : la commande de jointure, avec le secret du groupe, passe par l'entrée standard de SSH, jamais sur la ligne de commande de la cible.
- **Vérification** : pour chaque machine, l'outil attend que l'agent soit **joint et en ligne** dans la console.
- **Résultat** : un bilan est affiché ; un journal par cible est écrit dans `/var/log/sentinel-fim-server-deploy/`.
- **Code de retour** : non nul si une machine a échoué.

**Machines Windows, par PowerShell Remoting (WinRM), depuis un poste d'administration.** Le script est dans `share/deploy/Deploy-SentinelAgents.ps1`, et téléchargeable depuis Console → Déploiement.

```powershell
# commande de jointure du groupe : Console → Déploiement (bloc PowerShell), ou sur le serveur :
#   sudo sentinel-fim-server-setup join-command --os windows --group production > join-production.ps1
.\Deploy-SentinelAgents.ps1 -ComputerListFile .\serveurs.txt -JoinCommandFile .\join-production.ps1 [-Credential (Get-Credential)]
```

Pour chaque machine, le script vérifie que le service est démarré et en démarrage automatique. Il produit un bilan et un journal CSV.

**Autres méthodes.** MSI pour GPO, Intune et SCCM ; paquets deb/rpm pour les dépôts internes ; rôle Ansible. Voir [AGENTS.md](AGENTS.md).

**État des jointures.**
- **Sur le serveur** : `sudo sentinel-fim-server-setup agents` liste l'hôte, le groupe, le système, la version de l'agent, s'il est en ligne et quand il a été vu.
- **Dans la console** : la page **Déploiement** affiche les dernières jointures et le nombre d'agents en ligne.

**API locale.** Les commandes `agents`, `agent-join`, `deploy`, `join-command` et le message d'accueil utilisent une API locale du serveur. Elle n'accepte que les connexions de la boucle locale, avec un jeton renouvelé à chaque démarrage et lisible par root seulement (`<données>/local-api.token`). Chaque obtention d'une commande de jointure est journalisée.

## 4. Habillage du système

```bash
sudo sentinel-fim-server-setup branding apply [--full|--minimal] [--env-label PRODUCTION] [--grub-timeout 5] [--shell-audit] [--shell-timeout 900]
sudo sentinel-fim-server-setup branding status
sudo sentinel-fim-server-setup branding revert
```

| Élément | Ce qui est fait |
|---|---|
| **Menu de démarrage GRUB** | Thème SENTINEL : fond, logo, panneau du menu, compte à rebours, aide clavier, polices embarquées. Entrées nommées « SENTINEL-AGENTIC-FIM (Ubuntu 24.04) ». Une console série existante est conservée (`gfxterm serial`). `grub.cfg` est généré dans un fichier temporaire et vérifié (`grub-script-check`) avant de remplacer l'existant. |
| **Écran de démarrage et d'arrêt (Plymouth)** | Thème `sentinel` : logo animé, barre de progression, messages du système. Saisie de la **phrase de passe des disques chiffrés** (LUKS) incluse. Textes propres à l'arrêt, au redémarrage et aux mises à jour. Option `splash` ajoutée au noyau, initramfs reconstruit. Plymouth est installé s'il manque et qu'un dépôt est accessible. |
| **Bannière avant connexion** | Console (`/etc/issue`) : logo, hôte, adresse IP, URL de la console, avertissement légal. SSH (`/etc/issue.net` + `Banner`, validé par `sshd -t`) : avertissement légal **avant l'authentification**. |
| **Message d'accueil** | À chaque connexion (SSH, console) : version, environnement, hôte, système, ressources. Puis l'état en direct du serveur, des agents en ligne, des alertes ouvertes et critiques, de l'agent local et de la dernière sauvegarde. Les sections promotionnelles du MOTD d'Ubuntu sont désactivées ; les annonces de mises à jour de sécurité et de redémarrage requis sont conservées. |
| **Shell** | Invite SENTINEL avec l'étiquette d'environnement, root en rouge, code de retour en cas d'erreur, titre de fenêtre. Historique horodaté et partagé (10 000 lignes). Raccourcis `sfim`, `sfim-logs`, `sfim-agent-logs`, complétion. En option : **journal de toutes les commandes** dans syslog/authpriv (`--shell-audit`, PCI DSS 10.2) et **déconnexion après inactivité** (`--shell-timeout`). Pour garder son invite : `export SENTINEL_PROMPT=0` dans `~/.bashrc`. |
| **Identité** | `/etc/sentinel-release` (appliance, version, base) et nom d'hôte « pretty ». |

**Rendu réel**, capturé dans la VM de recette pendant le redémarrage :

<p align="center"><img src="images/appliance-grub.png" width="49%" alt="Menu GRUB SENTINEL"> <img src="images/appliance-plymouth.png" width="49%" alt="Écran de démarrage Plymouth SENTINEL"></p>
<p align="center"><img src="images/appliance-console.png" width="70%" alt="Bannière avant connexion, accueil et invite du shell sur la console"></p>

**Paramètres du noyau ajoutés** (mode `--full`) : `splash quiet`, `plymouth.use-simpledrm` (l'écran s'affiche aussi sur le framebuffer du micrologiciel : contrôleur BMC/iDRAC/iLO, VGA de base, machines virtuelles). Si une console série est déclarée (images cloud, consoles BMC série), elle est conservée, la console écran passe en dernier et `plymouth.ignore-serial-consoles` évite que Plymouth bascule tout en mode texte. Les messages du noyau restent sur la console série. Touche `Échap` pendant le démarrage : détail des messages.

**Volontairement non modifiés.**
- **`/etc/os-release` et `/etc/lsb-release`** : les gestionnaires de paquets, les scanners de vulnérabilités, les contrôles CIS et l'inventaire de la banque doivent continuer à voir le système réel (Ubuntu 24.04, RHEL 9…).
- **Le nom d'hôte réel** : les certificats et les agents en dépendent.

**Réversible.** Chaque fichier modifié est sauvegardé dans `/var/lib/sentinel-fim-branding/` et noté dans un manifeste. `branding revert` remet tout à l'identique : fichiers, sections MOTD réactivées, thème Plymouth précédent et initramfs, `grub.cfg` régénéré, nom d'hôte « pretty ». La recette compare `/etc/issue` à l'original, octet par octet.

**Systèmes.** Debian 12, Ubuntu 22.04 et 24.04, RHEL, Rocky et Alma 8/9, SUSE ; amd64 et arm64. Avec un chargeur autre que GRUB (systemd-boot, conteneur), la partie démarrage est ignorée avec un message. Le reste s'applique.

## 5. Recette (GitHub Actions)

`e2e-appliance` :

- **VM Ubuntu 24.04 réelle (KVM, image cloud officielle)** :
  - installation du paquet amd64 en une commande ;
  - agent du serveur joint d'office et en ligne ;
  - habillage complet, les 9 éléments vérifiés ;
  - **redémarrage filmé**, avec vérification que tout revient seul ;
  - **recette visuelle** (`tools/e2e/check-boot.py`) : le menu GRUB habillé puis l'écran Plymouth doivent apparaître dans les images filmées, sinon la recette échoue. Un thème GRUB invalide ou un Plymouth retombé en mode texte ne passent pas inaperçus ;
  - connexion sur la console (captures de l'accueil et de l'invite) ;
  - bannière SSH avant authentification ;
  - initramfs contenant le thème ;
  - `branding revert`, puis comparaison avec l'état d'origine.

  Les captures sont publiées sur la branche `captures`.
- **arm64 (Ubuntu 24.04 arm64)** : paquet arm64, **déploiement et jointure d'un agent par SSH** (`deploy`), refus signalé pour une cible injoignable, `agent-join` idempotent, habillage complet (GRUB arm64), puis retrait.
- **Windows Server 2022** : **déploiement et jointure par PowerShell Remoting** (`Deploy-SentinelAgents.ps1`), service en démarrage automatique, hôte joint dans la console.

`e2e-server` installe aussi les deux paquets (Ubuntu 22.04 et 24.04 amd64, 24.04 arm64) et teste la mise à jour, le retour arrière, la sauvegarde, la restauration et la désinstallation. `release` construit les deux paquets à chaque version.
