# Intégrité des bases de données

L'agent natif surveille le **catalogue** des bases de données de son hôte. Il détecte toute création, modification ou suppression :
- tables et colonnes ;
- vues ;
- procédures et fonctions ;
- déclencheurs ;
- rôles et comptes ;
- privilèges ;
- extensions ;
- changements de mot de passe.

La console montre la **différence du code** d'une procédure comme celle d'un fichier.

C'est la surface visée par les fraudes internes et les attaques sur les systèmes de paiement : procédure de paiement détournée, déclencheur qui copie des données, compte administrateur ajouté, privilèges élargis. Exigences couvertes :
- PCI DSS 4.0.1 §10.2.1 et §11.5.2 ;
- DORA art. 9 et 10 ;
- ISO/IEC 27001:2022 A.8.9 et A.8.32 ;
- SWIFT CSCF 6.2.

## Moteurs

| Moteur | Client utilisé | Objets suivis |
|---|---|---|
| PostgreSQL 12+ | `psql` | schémas, tables (colonnes, contraintes, RLS), vues, vues matérialisées, fonctions, procédures, déclencheurs, déclencheurs d'événements, extensions, privilèges, rôles, bases, mots de passe |
| MySQL 8, MariaDB 10.5+ | `mysql` / `mariadb` | schémas, tables, vues, procédures, fonctions, déclencheurs, événements planifiés, privilèges globaux, par base et par table, mots de passe |
| SQL Server 2017+ | `sqlcmd` (ODBC) | schémas, tables, vues, procédures, fonctions, déclencheurs (`EXECUTE AS` compris), utilisateurs et rôles de base, permissions, connexions et rôles serveur, mots de passe |
| Oracle 12c+ (23ai compris) | `sqlplus` (Instant Client) | paquetages, procédures, fonctions, déclencheurs, types, tables, vues, comptes, privilèges système, rôles et privilèges objet |

**Mots de passe.**
- L'agent ne voit jamais un mot de passe en clair : il compare une empreinte de son empreinte.
- Aucun contenu n'est transmis pour ce type d'objet.

## Sécurité du dispositif

**Ce que transmet le serveur.**
- Uniquement des paramètres de connexion, dans la politique signée (Ed25519), revalidés par l'agent.
- Les requêtes SQL font partie de l'agent ; les clients des éditeurs sont cherchés aux emplacements standard. Le serveur ne peut ni choisir un programme ni envoyer du SQL.

**Mots de passe de connexion.**
- Ils ne quittent jamais l'hôte.
- Ils sont stockés dans un fichier du répertoire `db/` de l'agent : `/etc/sentinel-fim/db/` sous Linux, `C:\ProgramData\SENTINEL-FIM\db\` sous Windows. La politique ne nomme que ce fichier.
- Un fichier lisible par d'autres comptes est refusé.

**Authentification sans mot de passe.**
- `os_user` (Linux) : PostgreSQL en authentification *peer*, MySQL/MariaDB par *socket*, Oracle par `/ AS SYSDBA`.
- `integrated` : SQL Server en authentification Windows.

**Bases locales uniquement par défaut.** Un hôte distant doit être autorisé dans la configuration locale de l'agent (`"db_hosts": ["db01.banque.local"]` dans `agent.json`). Un serveur compromis ne peut donc pas faire envoyer des identifiants ailleurs.

**Moindre privilège.** Un compte de lecture du catalogue suffit :

| Moteur | Droits |
|---|---|
| PostgreSQL | `pg_read_all_settings`, et superutilisateur ou `os_user postgres` pour les mots de passe |
| MySQL | `SELECT` sur `mysql.user` et `SHOW_ROUTINE` (8.0.20+) |
| SQL Server | `VIEW ANY DEFINITION`, `VIEW SERVER STATE`, et `CONTROL SERVER` pour les mots de passe |
| Oracle | `SELECT_CATALOG_ROLE` |

## Configuration

Dans **Configuration → Déploiement → Politique d'agent**, champ *Bases surveillées* :

```json
[
  {"name": "core",   "engine": "postgres", "os_user": "postgres"},
  {"name": "cartes", "engine": "mysql",    "host": "127.0.0.1", "port": 3306, "user": "fim_reader", "cred_file": "cartes.pw"},
  {"name": "swift",  "engine": "mssql",    "host": "localhost", "integrated": true},
  {"name": "ledger", "engine": "oracle",   "host": "localhost", "port": 1521, "service": "ORCLPDB1", "user": "fim_reader", "cred_file": "ledger.pw",
   "interval_minutes": 10}
]
```

**Paramètres.**
- `databases` restreint la lecture à certaines bases ; vide, toutes les bases utilisateur sont lues.
- `interval_minutes` vaut 15 par défaut, de 1 à 1440.
- `trust_cert` (SQL Server) accepte un certificat auto-signé du serveur local.

**Première lecture.** Elle établit la référence, sans événement. Ensuite, chaque écart devient un événement `db://moteur/nom[/base]/type/schéma.objet`, rapproché des changements autorisés : un motif `db://postgres/core/**` dans une fenêtre de changement couvre une mise en production.

**Lecture immédiate.** Commande signée `db_snapshot`.

**Sévérité.** Le code (procédures, fonctions, déclencheurs, paquetages) et les privilèges sont de criticité 4. Le risque augmente :
- quand un privilège d'administration est accordé (`SUPERUSER`, `sysadmin`, `DBA`, `WITH GRANT OPTION`…) ;
- quand du code se met à lire, écrire ou exécuter hors de la base (`COPY … PROGRAM`, `INTO OUTFILE`, `UTL_FILE`, `UTL_HTTP`, `xp_cmdshell`, `OPENROWSET`…).

Les techniques MITRE ATT&CK associées sont T1505.001 (procédures stockées) et T1098 (manipulation de comptes).

**Différences.**
- L'ancienne et la nouvelle définition sont conservées comme des versions, avec masquage des secrets : la différence s'ouvre depuis l'événement.
- La taille maximale suit le réglage « contenu capturé » (256 Ko par défaut).

## Recette

`e2e-database` installe de vrais moteurs sur la machine de recette : PostgreSQL 16, MySQL 8, SQL Server 2022 et Oracle Database 23ai Free. L'agent établit la référence de chacun, puis doit détecter, avec la différence du code :

| Moteur | Modification malveillante |
|---|---|
| PostgreSQL | fonction de paiement qui copie les IBAN ; superutilisateur créé |
| MySQL | procédure d'autorisation qui exporte les titulaires ; `GRANT ALL` |
| SQL Server | procédure SWIFT qui appelle `xp_cmdshell` ; connexion `sysadmin` |
| Oracle | procédure comptable qui utilise `UTL_FILE` ; `GRANT DBA` |
