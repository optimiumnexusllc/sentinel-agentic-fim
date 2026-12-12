# Intégrité des équipements réseau (sans agent)

Les routeurs, commutateurs et pare-feux n'acceptent pas d'agent. Le serveur lit leur configuration en cours par SSH et traite chaque différence comme un événement d'intégrité, avec la différence de configuration. Exigences couvertes :
- PCI DSS 4.0.1 §1.2.8 (configurations des contrôles de sécurité réseau) et §11.5.2 ;
- DORA art. 9 ;
- ISO/IEC 27001:2022 A.8.9 et A.8.20.

## Équipements

| Type | Commande lue | Lignes volatiles retirées |
|---|---|---|
| Cisco IOS / IOS-XE | `show running-config` | `Building configuration`, `Current configuration :`, `! Last configuration change…`, `! NVRAM config last updated…`, `ntp clock-period` |
| Cisco NX-OS | `show running-config` | `!Time:`, `!Running configuration last done at:` |
| Arista EOS | `show running-config` | `! Command:`, `! Startup-config last modified…` |
| Juniper Junos | `show configuration \| display set \| no-more` | `## Last commit:`, `## Last changed:` |
| Fortinet FortiOS | `show full-configuration` | `#config-version=`, `#conf_file_ver=`, `#buildno=` |
| Générique | commande saisie | — |

## Sécurité

**Client.** Le client OpenSSH du serveur (`ssh`), sans fichier de configuration utilisateur. Le serveur doit pouvoir joindre l'équipement (port 22 par défaut).

**Authentification.**
- Par défaut, la **clé de la plateforme** (Ed25519, créée au premier usage). Sa partie publique s'affiche dans la console, à autoriser pour un compte en **lecture seule** sur chaque équipement.
- À défaut, un mot de passe scellé (AES-GCM), transmis au client par `SSH_ASKPASS`, jamais en ligne de commande.

**Clé d'hôte.**
- Elle est épinglée à la première collecte, par équipement.
- Une clé différente bloque la collecte et lève une alerte critique « Clé d'hôte SSH de l'équipement changée » : interception possible, T1557.
- Le nouvel épinglage, après confirmation de l'équipe réseau, est soumis aux quatre yeux, comme la suppression ou la suspension d'un équipement.

## Détection

**Référence.** La première configuration lue est conservée comme référence, sans événement.

**Changement.** Chaque changement donne un événement `netcfg://<équipement>/running-config` :
- de criticité 4 ;
- rapproché des changements autorisés (un motif `netcfg://core-*` couvre une fenêtre de maintenance réseau) ;
- avec la différence de configuration, secrets masqués.

**Risque relevé** pour les lignes ajoutées :
- compte d'administration (T1098) ;
- communauté SNMP (T1602.001) ;
- règle `permit any any` / `accept` (T1562.004) ;
- journalisation, AAA ou filtrage désactivé (T1562.001) ;
- accès telnet ou http (T1021) ;
- route par défaut ou recopie de trafic (T1599).

Une ligne de journalisation, d'AAA ou de filtrage **retirée** relève aussi le risque.

## Mise en place

1. Créer un compte en lecture seule sur l'équipement :
   - Cisco : `privilege 1` et une vue `show running-config` ;
   - Junos : classe `read-only`.
2. Lui autoriser la clé publique affichée dans **Opérations → Équipements réseau**.
3. Ajouter l'équipement : type, adresse, compte, période (60 min par défaut, de 5 à 1440).
4. « Collecter » : la référence est établie et la clé d'hôte épinglée.

API :

| Route | Rôle |
|---|---|
| `GET /api/netdevices` | auditeur |
| `POST /api/netdevices`, `PUT /api/netdevices/{id}`, `DELETE /api/netdevices/{id}` | administrateur |
| `POST /api/netdevices/{id}/collect` | analyste |
| `POST /api/netdevices/{id}/repin` | administrateur |

## Recette

`e2e-network` : un vrai serveur OpenSSH joue deux équipements, un Cisco IOS (clé de la plateforme) et un Junos (mot de passe). La recette vérifie :
- la référence et l'épinglage de la clé d'hôte ;
- qu'une ligne volatile n'est pas signalée ;
- qu'un compte d'administration ajouté et une règle `permit ip any any` sont détectés, avec la différence ;
- que l'activation de telnet sur le Junos est détectée ;
- qu'un « remplacement » de l'équipement (nouvelle clé d'hôte) lève l'alerte critique.
