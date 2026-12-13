# Mise hors service sécurisée

Cette procédure efface définitivement les données et les réglages de la plateforme, sur le serveur comme sur les hôtes surveillés (règlement (UE) 2024/2847, annexe I, partie I, point 2 m). Elle s'applique à la fin d'utilisation, à la réaffectation d'un serveur ou au retour d'un matériel.

> **Irréversible.** Le journal d'audit et l'archive scellée sont effacés avec le reste. Les obligations de conservation (PCI DSS, DORA, règles internes) imposent souvent de les garder plusieurs années : exportez-les d'abord (étape 1).

## 1. Conserver ce qui doit l'être

- **Archive scellée et journal d'audit** : Console → Conformité → Archive, export. Ils restent vérifiables hors plateforme avec `sentinel-fim-sealverify`.
- **Rapports** de conformité et d'incidents.
- **Données à transférer vers un autre produit** : exports CSV/JSON des événements et alertes, transfert SIEM (syslog TLS). Transférez-les par un canal chiffré et authentifié, jamais par un partage ouvert.

## 2. Agents

Sur chaque hôte, après avoir retiré l'hôte de la console :

```bash
sudo sentinel-fim-agent uninstall -purge            # Linux, macOS
sentinel-fim-agent.exe uninstall -purge             # Windows (administrateur)
```

La commande :
1. lève les verrous et retire les leurres ;
2. restaure l'audit Windows d'origine ;
3. supprime le service ;
4. **écrase avec des octets aléatoires** puis supprime les fichiers de l'agent : clés, état scellé, coffre des versions de référence, file d'envoi, secret d'enrôlement, autorité épinglée, journal, configuration.

Paquets deb/rpm/MSI : désinstaller ensuite le paquet (`apt purge`, `dnf remove`, `msiexec /x`).

## 3. Serveur

Arrêtez le serveur. La commande refuse de s'exécuter tant qu'il tourne. Lancez ensuite :

```bash
sudo systemctl stop sentinel-fim
sudo /opt/sentinel-fim/bin/sentinel-fim-server -data /var/lib/sentinel-fim \
     -decommission -confirm /var/lib/sentinel-fim
```

Le chemin est répété pour confirmer. La commande :
1. écrase avec des octets aléatoires, puis supprime, toutes les clés : signature, autorité TLS interne, scellement, jetons d'API, clés de déploiement SSH ;
2. supprime le reste du répertoire de données (événements, contenus capturés, références, comptes, réglages) ;
3. affiche le bilan.

Désinstallez ensuite le paquet, l'unité systemd et le compte de service.

## 4. Copies hors du répertoire de données

| Copie | Action |
|---|---|
| Serveur de secours (haute disponibilité) | même commande sur le secours |
| Sauvegardes, instantanés de VM ou de stockage | suppression selon la procédure de sauvegarde |
| SIEM, exports, archives externalisées | selon leur propre politique de conservation |
| Disques SSD, systèmes de fichiers copie sur écriture | l'écrasement n'y garantit pas l'effacement physique : **détruire la clé du chiffrement de disque** (LUKS, BitLocker), ou procéder à l'effacement sécurisé du support |

Le chiffrement du disque des serveurs est recommandé dès l'installation ([DURCISSEMENT.md](DURCISSEMENT.md)) : en fin de vie, détruire sa clé rend toutes les copies illisibles d'un seul geste.
