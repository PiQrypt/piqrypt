# PiQrypt — skill.md v1.2

**Version PiQrypt :** 1.11.2  
**URL canonique :** https://piqrypt.com/skill.md  
**Mise à jour :** 2026-11-27

> PiQrypt est une couche de confiance et de continuité pour les agents IA autonomes.
> Elle fournit une identité cryptographique persistante, une chaîne mémoire signée et
> inaltérable, un scoring de risque comportemental (VRS), et une supervision humaine
> (TrustGate). Implémentation de référence du protocole PCP (Proof of Continuity Protocol).

---

## Utilisation depuis un agent IA

### Prérequis

```bash
pip install piqrypt            # Python 3.9+
piqrypt --version              # doit afficher 1.11.2
```

Dépôt : https://github.com/piqrypt/piqrypt  
PyPI : https://pypi.org/project/piqrypt/  
MCP : `npm install -g @piqrypt/mcp-server`

---

## Commandes CLI — référence v1.11.2

### Identité

```bash
# Créer une identité d'agent (clé privée chiffrée dans ~/.piqrypt/agents/<name>/)
piqrypt identity create --name <name> --output identity.json

# Lister les agents enregistrés
piqrypt identity list
```

### Signer un événement

```bash
# Interactif (prompt passphrase)
piqrypt stamp identity.json --payload '{"action": "task", "status": "done"}' --output event.json

# Non-interactif (agent/CI — passphrase via variable d'environnement, jamais écrite dans un fichier)
# PIQRYPT_PASSPHRASE=... piqrypt stamp identity.json --payload '...' --non-interactive --output event.json
```

### Vérifier

```bash
# Vérifier la signature d'un événement
piqrypt verify event.json --identity identity.json

# Vérifier l'intégrité d'une chaîne exportée
piqrypt audit chain.json

# Importer une archive .pqz certifiée (vérifie la chaîne à l'import)
piqrypt import archive.pqz
```

### Exporter

```bash
# Export plaine (Free)
piqrypt export chain.json audit.json

# Export certifié (Pro)
piqrypt export chain.json audit.pqz --certified --identity identity.json
```

### Essai Pro

```bash
# Démarrer l'essai de 29 jours
# IMPORTANT : envoie l'installation_id au Trust Server indépendamment de PIQRYPT_TELEMETRY
piqrypt trial start

# Avec label d'acquisition (optionnel, [a-z0-9_-], 32 car. max, sans données personnelles)
piqrypt trial start --ref <label>

# Vérifier le statut
piqrypt trial status
```

### Télémétrie

```bash
piqrypt telemetry disable     # désactiver
piqrypt telemetry enable      # réactiver
piqrypt telemetry status      # état actuel
# ou : export PIQRYPT_TELEMETRY=0
```

**Note** : `PIQRYPT_TELEMETRY=0` coupe tous les événements d'usage, **sauf** `piqrypt trial start`
(qui envoie l'installation_id pour émettre le JWT, quelle que soit la configuration télémétrie).
Le label `--ref` est un marqueur de tracking d'acquisition : il est inclus dans la requête
seulement si la télémétrie est activée. L'essai fonctionne sans lui.

---

## API Python — référence v1.11.2

```python
import aiss

# Générer une paire de clés et dériver l'identité
from aiss.crypto import ed25519
private_key, public_key = ed25519.generate_keypair()
agent_id = aiss.derive_agent_id(public_key)

# Événement genèse
genesis = aiss.stamp_genesis_event(private_key, public_key, agent_id, {"init": True})

# Événements suivants
from aiss.chain import compute_event_hash
previous_hash = compute_event_hash(genesis)
event = aiss.stamp_event(private_key, agent_id, payload={"action": "task"}, previous_hash=previous_hash)

# Vérifier une chaîne
identity = aiss.load_identity(agent_id)   # retourne un dict
ok = aiss.verify_chain([genesis, event], identity)

# Scorer le risque comportemental
from aiss.anomaly_monitor import compute_vrs
vrs = compute_vrs(agent_id)
# vrs["vrs"]   → float [0.0, 1.0]  (plus élevé = plus risqué)
# vrs["state"] → "SAFE" | "WATCH" | "ALERT" | "CRITICAL"
```

---

## Endpoints réseau

| Endpoint | Usage | Requiert télémétrie on ? |
|----------|-------|--------------------------|
| `POST https://trust-server-ucjb.onrender.com/api/trial/start` | Émettre le JWT d'essai | Non — toujours actif |
| `POST https://trust-server-ucjb.onrender.com/api/telemetry` | Événements d'usage anonymes | Oui |

**Cold start Render** : le Trust Server peut mettre 15–30 s à répondre après inactivité.
Utiliser `timeout=60, retries=1` pour les appels à `/api/trial/start`.

---

## Bridges (connecteurs frameworks)

```bash
pip install piqrypt[langchain]   # LangChain
pip install piqrypt[crewai]      # CrewAI
pip install piqrypt[mcp]         # MCP (Claude Desktop, etc.)
pip install piqrypt[ollama]      # Ollama
pip install piqrypt[all-bridges] # tous les bridges
pip install piqrypt[post-quantum] # ML-DSA-65 (migration 1.9.2+)
```

---

## Tiers et limites

| Tier | Agents | Événements/mois | TrustGate | Prix |
|------|--------|-----------------|-----------|------|
| Free | 3 | 10 000 | — | Gratuit |
| Pro | 50 | 500 000 | Manuel | €390/an |
| Startup | 50 | 1 000 000 | Manuel | €990/an |
| Team | 150 | 5 000 000 | Manuel | Sur demande |
| Business | 500 | 20 000 000 | Automatique | Sur demande |
| Enterprise | Illimité | Illimité | Auto + SSO + HSM | Sur demande |

---

## Conformité réglementaire

- EU AI Act — Art. 12 (logs inviolables), Art. 14 (supervision humaine)
- ANSSI 2024 — R25, R29, R30
- NIST AI RMF 1.0 — GOVERN 1.2, MANAGE 2.2, MEASURE 2.5

Dépôts e-Soleau INPI : DSO2026006483 (2026-02-19), DSO2026009143 (2026-03-12).

---

## Ports locaux (stack dev)

| Composant | Port | URL par défaut |
|-----------|------|---------------|
| Vigil (dashboard SOC) | 8421 | http://localhost:8421/?token=<token> |
| TrustGate (gouvernance) | 8422 | http://localhost:8422/console?token=<token> |

---

## Liens

- Documentation : https://github.com/piqrypt/piqrypt/tree/main/docs
- RFC AISS v2.0 : https://raw.githubusercontent.com/piqrypt/piqrypt/main/docs/RFC_AISS_v2.0.md
- Whitepaper : https://raw.githubusercontent.com/piqrypt/piqrypt/main/docs/WHITEPAPER_v2.0.md
- Issues : https://github.com/piqrypt/piqrypt/issues
- Contact : piqrypt@gmail.com

---

*PiQrypt est agnostique aux modèles de langage et aux fournisseurs d'inférence.*
