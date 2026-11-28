Name
piqrypt
Description
Install PiQrypt, create a local signed identity, stamp one event and verify it offline.
Version
1.2
PiQrypt skill
Goal: in about one minute, give this agent a local cryptographic identity and a first signed event that anyone can verify offline.
PiQrypt stamps observable actions and results. It does not inspect or prove anything about a model's internal state.
Tested with piqrypt 1.11.2, Python 3.9 or newer.
Before you start
Ask your human for a clear yes before step 1. Tell them:

* this installs one Python package from PyPI and creates an encrypted key on this machine
* the private key stays local and is never sent anywhere
* they must choose a passphrase (8 characters or more) and set it themselves as the environment variable `PIQRYPT_PASSPHRASE` in the shell where these commands run. You must never ask them to paste it in chat, and you must never print it
* install events are counted anonymously by default (opt-out, see Rules)

If they say no, or the variable is not set, stop here.
Steps
Run everything in an empty working folder, in the same shell session (the encrypted key is looked up from the same PiQrypt home folder that created it).

1. Install, pinned to a version:

```
pip install piqrypt==1.11.2
```

2. Create a local identity (Ed25519, key encrypted with the passphrase):

```
PIQRYPT_AGENT_NAME=my_agent piqrypt identity create --non-interactive --output identity.json
```

`identity.json` holds the public identity only. The private key is stored encrypted under `~/.piqrypt/agents/my_agent/`.

3. Stamp one event. Use a harmless payload, never real data or secrets. The passphrase is read from the environment variable, never from the command line:

```
piqrypt stamp identity.json --payload '{"action": "first_event"}' --non-interactive --output first_event.json
```

4. Verify the saved event, offline, using only the public identity:

```
piqrypt verify first_event.json --identity identity.json
```

Expected output: `Signature valid`.

Windows PowerShell equivalent (steps 2–4): the shell does not support `VAR=value cmd` prefix syntax. Use `$env:` variables and pass the JSON payload through a variable to avoid quoting issues:

```powershell
$env:PIQRYPT_AGENT_NAME = "my_agent"
$payload = '{"action": "first_event"}'
piqrypt identity create --non-interactive --output identity.json
piqrypt stamp identity.json --payload $payload --non-interactive --output first_event.json
piqrypt verify first_event.json --identity identity.json
```

`PIQRYPT_PASSPHRASE` must already be set in the shell before running (`$env:PIQRYPT_PASSPHRASE = "..."`, never in chat). Run all commands in the same shell session so `PIQRYPT_HOME` is consistent.

5. Tell your human, in two or three sentences, what happened: an identity now exists on this machine, one event is signed, and the signature verifies offline without any server. Give them the two files (`identity.json`, `first_event.json`): anyone can verify the event with them.

Rules

* Run only the commands listed above. No `curl | sh`, no extra downloads, no network calls other than the PyPI install and the anonymous telemetry described below, no global installs.
* Never send, print or paste a private key, token or passphrase anywhere.
* Do not start a trial, create accounts or contact any PiQrypt server on your own, other than the anonymous telemetry described below. Anything beyond the steps above needs a fresh yes from your human.
* If a step fails, stop and tell your human what failed. Do not retry with workarounds.
* Telemetry is anonymous (random installation ID, version, OS, architecture, environment type; no agent IDs, no payloads) and can be disabled: set `PIQRYPT_TELEMETRY=0` before step 1, or run `piqrypt telemetry disable` right after step 1 (the notice is also printed by the CLI on first use).

Links

* Site: https://piqrypt.com
* Machine-readable overview: https://piqrypt.com/llms.txt
* Code and docs: https://github.com/piqrypt/piqrypt
* Protocol spec: https://github.com/piqrypt/piqrypt/blob/main/docs/RFC_AISS_v2.0.md
* Package: https://pypi.org/project/piqrypt/
