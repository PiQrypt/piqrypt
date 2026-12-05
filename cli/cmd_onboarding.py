# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Apache License, Version 2.0.
# See cli/LICENSE for full terms.

"""
piqrypt demo / piqrypt init — Onboarding UX commands.
"""

import os
import sys
import json
import time
import getpass
import subprocess
import webbrowser
from pathlib import Path


# ── Couleurs ──────────────────────────────────────────────────────────────────

def _c(t, code):
    return f"\033[{code}m{t}\033[0m" if sys.stdout.isatty() else t

def bold(t):   return _c(t, "1")
def green(t):  return _c(t, "92")
def cyan(t):   return _c(t, "96")
def yellow(t): return _c(t, "33")
def dim(t):    return _c(t, "2")
def red(t):    return _c(t, "91")


# ── Constantes ────────────────────────────────────────────────────────────────

BRIDGES = [
    ("langchain", "LangChain",     "🦜"),
    ("crewai",    "CrewAI",        "🤖"),
    ("autogen",   "AutoGen",       "⚡"),
    ("mcp",       "MCP",           "🔌"),
    ("ollama",    "Ollama",        "🦙"),
    ("ros2",      "ROS2",          "🦾"),
    ("rpi",       "Raspberry Pi",  "🍓"),
    ("nocode",    "No-Code / MCP", "✨"),
]

FAMILIES = [
    ("nexus",      "Nexus Labs    — DevOps / Infra   (Ollama + LangGraph)"),
    ("pixelflow",  "PixelFlow     — Digital Agency   (CrewAI)"),
    ("alphacore",  "AlphaCore     — Quant Trading    (AutoGen)"),
]

VIGIL_URL   = "http://localhost:8421"
VIGIL_TOKEN = "test_token_local_dev"

SNIPPETS = {
    "langchain": """\
from piqrypt.bridges.langchain import PiQryptCallbackHandler

handler = PiQryptCallbackHandler(identity_file="{name}")
chain = your_chain.with_config(callbacks=[handler])
""",
    "crewai": """\
from piqrypt.bridges.crewai import AuditedAgent as Agent

agent = Agent(
    role="Analyst",
    goal="...",
    agent_name="{name}",
)
""",
    "autogen": """\
from piqrypt.bridges.autogen import AuditedAssistant

assistant = AuditedAssistant(
    name="{name}",
    agent_name="{name}",
)
""",
    "mcp": """\
from piqrypt.bridges.mcp import AuditedMCPClient


class MyClient(AuditedMCPClient):
    async def _do_call_tool(self, tool_name, arguments):
        # call your own MCP session here and return its result
        return await my_session.call_tool(tool_name, arguments)


client = MyClient(identity_file="{name}")
# The class records calls; it does not open an MCP connection itself.
""",
    "ollama": """\
from piqrypt.bridges.ollama import AuditedOllama

llm = AuditedOllama(
    model="llama3.2",
    agent_name="{name}",
)
""",
    "ros2": """\
from piqrypt.bridges.ros import AuditedNode

class MyNode(AuditedNode):
    def __init__(self):
        super().__init__("my_node", identity_file="{name}")
""",
    "rpi": """\
from piqrypt.bridges.rpi import AuditedPiAgent

agent = AuditedPiAgent(
    name="{name}",
    agent_name="{name}",
)
""",
    "nocode": """\
# A no-code MCP server is not available in this release.
# To audit MCP calls, use the MCP example with your own client (see bridges/mcp/README.md).
""",
}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _launcher_path() -> Path:
    root = _repo_root()
    candidate = root / "cli" / "piqrypt_start.py"
    if candidate.exists():
        return candidate
    fallback = root / "piqrypt_start.py"
    if fallback.exists():
        return fallback
    raise FileNotFoundError("piqrypt_start.py not found")


def _start_vigil_bg() -> subprocess.Popen:
    launcher = _launcher_path()
    env = {
        **os.environ,
        "VIGIL_TOKEN":         VIGIL_TOKEN,
        "VIGIL_DEV_DELETE":    "1",
        "PIQRYPT_SCRYPT_N":    "16384",
        "VIGIL_NO_BROWSER":    "1",
        "PYTHONIOENCODING":    "utf-8",
    }
    return subprocess.Popen(
        [sys.executable, str(launcher), "--vigil"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _wait_vigil(timeout: int = 12) -> bool:
    import urllib.request
    import urllib.error
    url = f"{VIGIL_URL}/health"
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=1)
            return True
        except Exception:
            time.sleep(0.5)
    return False


def _open_vigil(no_browser: bool = False) -> None:
    if no_browser:
        return
    url = f"{VIGIL_URL}/?token={VIGIL_TOKEN}"
    try:
        webbrowser.open(url)
    except Exception:
        pass


def _copy_to_clipboard(text: str) -> bool:
    try:
        if sys.platform == "win32":
            proc = subprocess.Popen(
                ["clip"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            proc.communicate(input=text.encode("utf-16-le"))
            return proc.returncode == 0
        elif sys.platform == "darwin":
            proc = subprocess.Popen(
                ["pbcopy"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            proc.communicate(input=text.encode("utf-8"))
            return proc.returncode == 0
        else:
            for tool in ("xclip -selection clipboard", "xsel --clipboard --input"):
                parts = tool.split()
                proc = subprocess.Popen(
                    parts, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                proc.communicate(input=text.encode("utf-8"))
                if proc.returncode == 0:
                    return True
    except Exception:
        pass
    return False


# ── cmd_demo ──────────────────────────────────────────────────────────────────

def cmd_demo(args):
    """piqrypt demo [--family nexus|pixelflow|alphacore] [--no-browser]"""
    family = getattr(args, 'family', None)
    no_browser = getattr(args, 'no_browser', False)

    print()
    print(bold("  ╔══════════════════════════════════════╗"))
    print(bold("  ║       PiQrypt — Live Demo            ║"))
    print(bold("  ╚══════════════════════════════════════╝"))
    print()

    if not family:
        print("  Choisissez une famille d'agents :\n")
        for i, (fid, label) in enumerate(FAMILIES, 1):
            print(f"    {bold(str(i))}.  {label}")
        print()
        while True:
            try:
                choice = input("  Votre choix [1-3] : ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n  Annulé.")
                return 0
            if choice in ("1", "2", "3"):
                family = FAMILIES[int(choice) - 1][0]
                break
            print(red("  Choix invalide."))

    family_label = next((label for fid, label in FAMILIES if fid == family), family)
    print(f"  Famille : {cyan(family_label.strip())}")
    print()

    # Démarrage Vigil
    print(f"  {dim('Démarrage Vigil...')}", end="", flush=True)
    vigil_proc = _start_vigil_bg()

    ok = _wait_vigil(timeout=12)
    if not ok:
        print(red(" ✗"))
        print(red("\n  Vigil n'a pas démarré dans les 12 secondes."))
        print(dim("  Vérifiez que le port 8421 est libre."))
        vigil_proc.terminate()
        return 1
    print(green(" ✓"))

    # Reset + lancement démo
    root = _repo_root()
    demo_script = root / "demos" / "demo_families.py"

    print(f"  {dim('Reset des agents demo...')}", end="", flush=True)
    try:
        import shutil as _shutil
        # Full purge — demo is an isolated sandbox, never touches user data
        _agents_dir = Path.home() / ".piqrypt" / "agents"
        if _agents_dir.exists():
            _shutil.rmtree(_agents_dir, ignore_errors=True)
        _agents_dir.mkdir(parents=True, exist_ok=True)
        _peers = Path.home() / ".piqrypt" / "peers.json"
        if _peers.exists():
            _peers.unlink(missing_ok=True)
        # Reset demo scripts
        legacy_script = root / "demos" / "demo_piqrypt_live.py"
        if legacy_script.exists():
            subprocess.run(
                [sys.executable, str(legacy_script), "--reset"],
                cwd=str(root),
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
            )
        subprocess.run(
            [sys.executable, str(demo_script), "--reset"],
            cwd=str(root),
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )
        print(green(" ✓"))
    except Exception:
        print(dim(" (skip)"))

    print(f"  {dim('Lancement des agents...')}", end="", flush=True)
    demo_env = {
        **os.environ,
        "VIGIL_TOKEN":       VIGIL_TOKEN,
        "PIQRYPT_SCRYPT_N":  "16384",
        "PYTHONIOENCODING":  "utf-8",
    }
    demo_proc = subprocess.Popen(
        [sys.executable, str(demo_script), "--family", family, "--loop", "--fast"],
        cwd=str(root),
        env=demo_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    print(green(" ✓"))

    time.sleep(2)

    print()
    print(f"  {green('✓')} Vigil       : {cyan(f'{VIGIL_URL}/?token={VIGIL_TOKEN}')}")
    print(f"  {green('✓')} Famille     : {cyan(family)}")
    print()

    _open_vigil(no_browser)

    print(bold(f"  {'━' * 44}"))
    print("  Agents en live dans Vigil — Ctrl+C pour arrêter")
    print(bold(f"  {'━' * 44}"))
    print()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        # Guaranteed cleanup — always runs
        print()
        print(dim("  Arrêt..."))
        for proc in (demo_proc, vigil_proc):
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            import shutil as _shutil
            _agents_dir = Path.home() / ".piqrypt" / "agents"
            if _agents_dir.exists():
                _shutil.rmtree(_agents_dir, ignore_errors=True)
            _peers = Path.home() / ".piqrypt" / "peers.json"
            if _peers.exists():
                _peers.unlink(missing_ok=True)
            _lockfile = Path.home() / ".piqrypt" / ".demo_active"
            if _lockfile.exists():
                _lockfile.unlink(missing_ok=True)
        except Exception:
            pass
        print(dim("  Stack arrêté."))

    print()
    return 0


# ── cmd_init ──────────────────────────────────────────────────────────────────

def cmd_init(args):
    """piqrypt init [--name NAME] [--bridge BRIDGE] [--no-browser]"""
    no_browser = getattr(args, 'no_browser', False)

    print()
    print(bold("  ╔══════════════════════════════════════╗"))
    print(bold("  ║       PiQrypt — Agent Setup          ║"))
    print(bold("  ╚══════════════════════════════════════╝"))
    print()

    # ── Nom de l'agent ────────────────────────────────────────────────────────
    agent_name = getattr(args, 'name', None)
    if not agent_name:
        try:
            raw = input(f"  Nom de l'agent {dim('[my-agent]')} : ").strip()
            agent_name = raw if raw else "my-agent"
        except (KeyboardInterrupt, EOFError):
            print("\n  Annulé.")
            return 0
    agent_name = agent_name.replace(" ", "-")

    # ── Choix du bridge ───────────────────────────────────────────────────────
    bridge_id = getattr(args, 'bridge', None)
    if not bridge_id:
        print()
        print("  Choisissez votre framework :\n")
        for i, (bid, label, icon) in enumerate(BRIDGES, 1):
            print(f"    {bold(str(i))}.  {icon}  {label}")
        print()
        while True:
            try:
                choice = input(f"  Votre choix [1-{len(BRIDGES)}] : ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n  Annulé.")
                return 0
            if choice.isdigit() and 1 <= int(choice) <= len(BRIDGES):
                bridge_id = BRIDGES[int(choice) - 1][0]
                break
            print(red("  Choix invalide."))

    bridge_label = next((label for bid, label, icon in BRIDGES if bid == bridge_id), bridge_id)

    # ── Passphrase ────────────────────────────────────────────────────────────
    passphrase = None
    try:
        print()
        pp = getpass.getpass(f"  Passphrase {dim('(optionnel — Entrée = sans)')} : ")
        if pp:
            pp2 = getpass.getpass("  Confirmer la passphrase : ")
            if pp != pp2:
                print(yellow("  ⚠  Passphrases différentes — clé stockée sans chiffrement."))
            else:
                passphrase = pp
    except (KeyboardInterrupt, EOFError):
        passphrase = None

    # ── Free tier agent limit check ───────────────────────────────────────────
    try:
        from aiss.license import get_tier
        _agents_dir = Path.home() / ".piqrypt" / "agents"
        _count = len([d for d in _agents_dir.iterdir()
                      if d.is_dir()]) if _agents_dir.exists() else 0
        if get_tier() == "free" and _count >= 3:
            print()
            print(red("  ✗ Free tier limit reached (3 agents)"))
            print(yellow("  → Upgrade at https://piqrypt.com/pricing"))
            print()
            return 1
    except Exception:
        pass

    # ── Génération des clés ───────────────────────────────────────────────────
    piqrypt_dir = Path.home() / ".piqrypt"
    identity_path = piqrypt_dir / f"{agent_name}.json"
    if identity_path.exists():
        print()
        print(red(f"  ✗ Le fichier existe déjà : {identity_path}"))
        print(dim("  Il n'est pas modifié. Choisissez un autre nom, ou déplacez ce fichier."))
        print()
        return 1

    print()
    print(f"  {dim('Génération des clés Ed25519...')}", end="", flush=True)

    # Même mécanisme que `piqrypt identity create` : la clé reste dans le magasin
    # de l'agent (chiffrée si une passphrase est donnée), chargeable par son nom.
    try:
        import aiss
        result = aiss.create_agent_identity(
            agent_name=agent_name, passphrase=passphrase, tier=aiss.get_tier()
        )
    except Exception as e:
        print(red(f" ✗\n  Erreur : {e}"))
        return 1

    agent_id = result["agent_id"]
    print(green(" ✓"))

    # ── Fiche d'identité (données publiques et emplacement de la clé) ─────────
    import datetime as _dt
    identity_doc = {
        "agent_name": agent_name,
        "agent_id":   agent_id,
        "public_key": result["identity"]["public_key"],
        "algorithm":  "Ed25519",
        "created_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bridge":     bridge_id,
        "key_path":   str(result["key_path"]),
        "encrypted":  result["encrypted"],
        "identity":   result["identity"],
    }

    try:
        piqrypt_dir.mkdir(parents=True, exist_ok=True)
        with open(identity_path, "x", encoding="utf-8") as f:
            json.dump(identity_doc, f, indent=2)
        print(f"  {green('✓')} Identité    : {dim(str(identity_path))}")
    except Exception as e:
        print(red(f"  ✗ Impossible d'écrire la fiche d'identité : {e}"))
        return 1

    print(f"  {green('✓')} Agent ID    : {cyan(agent_id[:24])}...")
    key_state = '🔒 chiffrée' if result['encrypted'] else dim('non chiffrée')
    print(f"  {green('✓')} Clé         : {key_state}")
    print(f"  {green('✓')} Bridge      : {bridge_label}")
    if result["encrypted"]:
        print(yellow("  ⚠  Définissez PIQRYPT_PASSPHRASE avant de lancer votre code."))

    # Genesis event — makes the agent immediately visible in Vigil
    try:
        from aiss import stamp_genesis_event
        from aiss.identity_session import IdentitySession
        _unlock_pp = passphrase if result["encrypted"] else None
        with IdentitySession().unlock(agent_name, _unlock_pp) as _session:
            _genesis = stamp_genesis_event(
                _session.private_key, _session.public_key, agent_id,
                {"bridge": bridge_id, "created_via": "piqrypt init"},
            )
            aiss.store_event(_genesis, agent_name=agent_name)
    except Exception as e:
        print(yellow(f"  ⚠  Agent not yet visible in Vigil ({e})"))

    # ── Snippet d'intégration ──────────────────────────────────────────────────
    snippet = SNIPPETS.get(bridge_id, SNIPPETS["langchain"]).replace("{name}", agent_name)

    print()
    print(bold(f"  {'━' * 44}"))
    print(f"  Snippet {bridge_label} :")
    print(bold(f"  {'━' * 44}"))
    for line in snippet.splitlines():
        print(f"  {cyan(line)}")
    print(bold(f"  {'━' * 44}"))
    if bridge_id in ("crewai", "autogen", "ollama", "ros2", "rpi"):
        print(yellow("  ⚠  Bridge en cours de révision : "
                     "ce snippet ne signe pas encore avec cette identité."))

    copied = _copy_to_clipboard(snippet)
    if copied:
        print(f"\n  {green('✓')} Snippet copié dans le clipboard.")

    # ── Démarrage Vigil ───────────────────────────────────────────────────────
    print()
    print(f"  {dim('Démarrage Vigil...')}", end="", flush=True)
    vigil_proc = _start_vigil_bg()

    ok = _wait_vigil(timeout=12)
    if not ok:
        print(red(" ✗"))
        print(yellow("  Vigil n'a pas démarré — continuez sans dashboard."))
        vigil_proc.terminate()
        print()
        print(bold(f"  {'━' * 44}"))
        print("  Prochaine étape : collez le snippet dans votre code.")
        print(bold(f"  {'━' * 44}"))
        print()
        return 0
    print(green(" ✓"))

    print(f"  {green('✓')} Vigil       : {cyan(f'{VIGIL_URL}/?token={VIGIL_TOKEN}')}")
    print()

    _open_vigil(no_browser)

    print(bold(f"  {'━' * 44}"))
    print("  Vigil ouvert — Ctrl+C pour arrêter")
    print(bold(f"  {'━' * 44}"))
    print()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass

    print()
    print(dim("  Arrêt Vigil..."))
    try:
        vigil_proc.terminate()
        vigil_proc.wait(timeout=5)
    except Exception:
        try:
            vigil_proc.kill()
        except Exception:
            pass

    print(dim("  Vigil arrêté."))
    print()
    return 0


# ── cmd_vigil ─────────────────────────────────────────────────────────────────

def cmd_vigil(args):
    """piqrypt vigil — Start Vigil and open the dashboard."""
    no_browser = getattr(args, 'no_browser', False)

    print()
    print(bold("  ╔══════════════════════════════════════╗"))
    print(bold("  ║       PiQrypt — Vigil Dashboard      ║"))
    print(bold("  ╚══════════════════════════════════════╝"))
    print()

    print(f"  {dim('Démarrage Vigil...')}", end="", flush=True)
    vigil_proc = _start_vigil_bg()

    ok = _wait_vigil(timeout=12)
    if not ok:
        print(red(" ✗"))
        print(red("  Vigil n'a pas démarré — port 8421 occupé ?"))
        vigil_proc.terminate()
        return 1
    print(green(" ✓"))

    agents_dir = Path.home() / ".piqrypt" / "agents"
    agent_count = len([d for d in agents_dir.iterdir()
                       if d.is_dir()]) if agents_dir.exists() else 0

    if agent_count > 0:
        print(f"  {green('✓')} Agents    : {cyan(str(agent_count))} agent(s) chargés")
    else:
        print(f"  {yellow('→')} Aucun agent — le wizard s'ouvrira dans Vigil")

    print(f"  {green('✓')} Vigil     : {cyan(f'{VIGIL_URL}/?token={VIGIL_TOKEN}')}")
    print()

    _open_vigil(no_browser)

    print(bold(f"  {'━' * 44}"))
    print("  Vigil ouvert — Ctrl+C pour arrêter")
    print(bold(f"  {'━' * 44}"))
    print()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        print()
        print(dim("  Arrêt Vigil..."))
        try:
            vigil_proc.terminate()
            vigil_proc.wait(timeout=5)
        except Exception:
            try:
                vigil_proc.kill()
            except Exception:
                pass
        print(dim("  Vigil arrêté."))
        print()

    return 0


# ── cmd_onboard ───────────────────────────────────────────────────────────────

def cmd_onboard(args):
    """piqrypt onboard — Ouvre la page d'onboarding interactive dans le browser."""
    import webbrowser
    from pathlib import Path
    page = Path(__file__).resolve().parent.parent / "static" / "onboarding" / "index.html"
    if page.exists():
        webbrowser.open(f"file:///{page}")
        print("  ✓ Onboarding page opened in browser")
    else:
        print(f"  ✗ Page not found: {page}")
    return 0
