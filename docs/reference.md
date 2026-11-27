# PiQrypt — Python API Reference v1.11.2

**Testé le :** 2026-11-27  
**Version :** 1.11.2 (wheel local)  
**Exécuté dans :** venv isolé, `PIQRYPT_HOME` temporaire, `PIQRYPT_TELEMETRY=0`

> Ce document couvre uniquement l'API Python publique vérifiée en exécution.
> Pas de tarifs, pas d'affirmations réglementaires non vérifiées.

---

## Installation

```bash
pip install piqrypt==1.11.2
```

---

## Identité — génération de clés

```python
import base64
import aiss
from aiss.crypto import ed25519

# Générer une paire de clés Ed25519
private_key, public_key = ed25519.generate_keypair()

# Dériver l'identifiant agent (base58, déterministe à partir de la clé publique)
agent_id = aiss.derive_agent_id(public_key)

# Construire le dict d'identité publique (safe à partager, pas de clé privée)
identity = {
    "version": "AISS-1.0",
    "agent_id": agent_id,
    "public_key": base64.b64encode(public_key).decode(),
    "algorithm": "Ed25519",
}
```

**Résultat d'exécution :**
```
derive_agent_id: OK -> 4ZWCXZ623azan9eQiypoWBbbsmFnwiev
identity dict: OK, keys=['version', 'agent_id', 'public_key', 'algorithm']
```

---

## Chaîne mémoire

```python
# Événement genèse (premier événement de la chaîne)
genesis = aiss.stamp_genesis_event(private_key, public_key, agent_id, {"init": True})
# Retourne un dict avec les clés : version, agent_id, timestamp, nonce, payload,
#                                   previous_hash, signature

# Calculer le hash du dernier événement
from aiss.chain import compute_event_hash
previous_hash = compute_event_hash(genesis)

# Événement suivant
event = aiss.stamp_event(
    private_key,
    agent_id,
    payload={"action": "task"},
    previous_hash=previous_hash,
)
```

**Résultat d'exécution :**
```
stamp_genesis_event: OK — keys: ['version', 'agent_id', 'timestamp', 'nonce', 'payload', 'previous_hash', 'signature']
stamp_event: OK — keys: ['version', 'agent_id', 'timestamp', 'nonce', 'payload', 'previous_hash', 'signature']
```

---

## Vérification de chaîne

```python
# Vérifier une chaîne d'événements (signature + intégrité hash + pas de replay + pas de fork)
ok = aiss.verify_chain([genesis, event], identity)
# Retourne True si la chaîne est valide
```

**Paramètre `identity` :** dict avec au minimum `{"public_key": "<base64>"}`.  
Ne pas utiliser `aiss.load_identity()` — cette fonction n'existe pas dans le module `aiss`.  
Pour une identité créée via CLI, utiliser `aiss.load_agent_identity(agent_id)` si l'agent
est enregistré dans `PIQRYPT_HOME`, ou construire le dict manuellement.

**Résultat d'exécution :**
```
verify_chain: True
```

---

## Scoring comportemental (VRS)

```python
from aiss.anomaly_monitor import compute_vrs

vrs = compute_vrs(agent_id)
# vrs["vrs"]   → float [0.0, 1.0]  (plus élevé = plus risqué)
# vrs["state"] → "SAFE" | "WATCH" | "ALERT" | "CRITICAL"
```

**Résultat d'exécution :**
```
compute_vrs: vrs=0.0 state=SAFE
```

---

## Vérification d'un événement individuel

```python
# Vérifier la signature d'un seul événement
ok = aiss.verify_event(event, identity)
```

---

## Exports et audit

```python
# Exporter la chaîne complète en JSON
audit = aiss.export_audit_chain(agent_id)

# Stocker un événement dans la mémoire locale
aiss.store_event(agent_id, event)
```

---

## Télémétrie

```python
# Désactiver la télémétrie anonyme
aiss.disable_telemetry()

# Activer
aiss.enable_telemetry()

# Vérifier l'état
enabled = aiss.is_telemetry_enabled()   # bool
status  = aiss.get_telemetry_status()   # dict
```

Ou via variable d'environnement : `PIQRYPT_TELEMETRY=0`

---

## Corrections par rapport à l'ancienne documentation

| Ancienne API (ne fonctionne pas) | API correcte |
|----------------------------------|--------------|
| `aiss.load_identity(agent_id)` | `aiss.load_agent_identity(agent_id)` (ou construire le dict manuellement) |
| `from aiss.tsa import stamp_with_tsa` | `from aiss.rfc3161 import stamp_event_with_tsa, TSAUnavailableError` |
| `from aiss.exports import export_chain_json` | `aiss.export_audit_chain(agent_id)` |
| `from aiss.verify_aiss2 import verify_aiss2_conformance` | `aiss.verify_aiss2_hybrid(event, identity)` |
| `from aiss.certification import certify_agent` | Non disponible en Free — nécessite Pro |

---

## Notes techniques

- `private_key` et `public_key` sont des **bytes** (pas des strings).
- `agent_id` est une chaîne **base58** dérivée de la clé publique.
- `identity["public_key"]` pour `verify_chain` est encodé en **base64 standard**.
- La chaîne est **append-only** — ne pas insérer entre deux événements existants.
- Un `nonce` UUID4 unique est généré par événement — jamais réutilisé.
- La signature couvre le document canonique RFC 8785 complet, sans le champ `signature`.
