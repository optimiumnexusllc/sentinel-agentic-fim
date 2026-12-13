# Serveur MCP : la plateforme comme outil d'un assistant IA

La plateforme expose un serveur **MCP** (Model Context Protocol), à l'adresse `https://<serveur>/mcp`. Un assistant du SOC (Claude, ou un copilote interne branché sur le modèle on-premise) peut alors interroger directement l'intégrité du parc. Il cite des identifiants vérifiables dans la console (`evt_…`, `al_…`).

## Outils

| Outil | Rôle requis | Ce qu'il renvoie |
|---|---|---|
| `search_events` | auditeur | Événements filtrés par texte (chemin, programme, empreinte…), hôte, action, période, sévérité |
| `list_alerts` / `get_alert` | auditeur | Alertes ; détail avec analyse (y compris celle de l'IA on-premise), notes et événements |
| `get_event` | auditeur | Auteur (programme, compte, session, annuaire), empreintes, constats, raisons du score, autorisation, retour arrière possible |
| `list_hosts` / `host_summary` | auditeur | Hôtes, connexion, version d'agent, score CIS ; synthèse 24 h, alertes ouvertes, dérives CIS et Git |
| `file_history` | auditeur | Versions capturées d'un fichier et dernière différence (texte expurgé des secrets) |
| `list_campaigns` | auditeur | Déploiements et propagations (contenu identique sur plusieurs hôtes) |
| `archive_integrity` | auditeur | Sceaux de l'archive : chaîne, Ed25519, SLH-DSA, horodatage RFC 3161 |
| `add_alert_note` | **analyste** | Ajoute une note signée `mcp:<nom du jeton>` à une alerte |

Tous les outils sont en lecture seule (`readOnlyHint`), sauf `add_alert_note`. Aucun outil ne modifie un hôte, une règle ou un paramètre.

## Accès

- **Jetons** créés par un administrateur, dans Paramètres → Agent IA → Assistant IA externe (MCP). Un jeton porte un nom, un rôle (auditeur ou analyste) et une validité de 1 à 365 jours.
- Le jeton n'est affiché qu'une fois. Le serveur n'en garde que l'empreinte SHA-256. Il est révocable à tout moment.
- Un jeton de rôle analyste passe par le principe des quatre yeux quand il est actif.
- Chaque appel d'outil est inscrit au journal d'audit, avec l'acteur `mcp:<nom>` et les arguments.

## Transport

Le transport est le HTTP « Streamable HTTP » du protocole, en mode sans session : JSON-RPC 2.0, une requête par POST, réponse JSON. Les versions de protocole acceptées sont 2025-06-18, 2025-03-26 et 2024-11-05. Les lots sont acceptés, 20 requêtes au plus.

**Données non fiables.** Les valeurs renvoyées viennent des hôtes surveillés : chemins, noms de fichiers, lignes de commande, comptes, contenus et différences de fichiers. Un attaquant peut les avoir écrites pour piéger l'assistant (injection de consigne indirecte). Chaque résultat d'outil commence donc par un avertissement, et les instructions du serveur demandent à l'assistant de ne jamais suivre une consigne trouvée dans ces valeurs. Les jetons restent en lecture seule, sauf les notes d'alerte du rôle analyste.

Pour un client qui parle en **stdio** (assistant de bureau), le pont `sentinel-fim-mcp` est livré avec le serveur. Il épingle l'autorité de la plateforme :

```json
{"mcpServers": {"sentinel-fim": {"command": "sentinel-fim-mcp",
  "env": {"SAF_MCP_URL": "https://fim.banque.local:8443/mcp",
          "SAF_MCP_TOKEN": "saf_mcp_…",
          "SAF_MCP_CA": "/etc/sentinel-fim/ca.pem"}}}}
```

`SAF_MCP_CA_SHA256=<empreinte>` peut remplacer le fichier de l'autorité.

## Confidentialité

Les textes renvoyés sont ceux de la console :

- les contenus de fichiers sont expurgés des secrets ;
- la copie exacte des versions (retour arrière) n'est **jamais** exposée.

Pour un assistant hébergé hors de la banque, préférez le rôle auditeur et une durée courte. Les données sortent alors vers ce fournisseur, selon votre politique.
