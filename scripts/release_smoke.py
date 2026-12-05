# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
"""
Release gate: exercise an INSTALLED piqrypt wheel the way a user would.

Run it with the interpreter of a clean environment where the built wheel is
installed (never against the source tree):

    python -I scripts/release_smoke.py --bridges mcp,langchain,hermes
    python -I scripts/release_smoke.py --bridges none        # core only

Everything happens in a temporary home directory. Exit code 0 means every check passed.
"""

import argparse
import asyncio
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ALL_BRIDGES = "autogen crewai hermes langchain mcp ollama openclaw ros rpi session".split()
ANNOUNCED = "mcp,langchain,hermes"
# Isolated, UTF-8 mode so that Windows consoles never break a child process.
PYTHON = (sys.executable, "-I", "-X", "utf8", str(Path(__file__).resolve()))


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def installed_only():
    import aiss
    import piqrypt

    for module in (aiss, piqrypt):
        path = Path(module.__file__).resolve()
        check(
            "site-packages" in path.parts, f"{module.__name__} is not the installed wheel: {path}"
        )


def home_dir():
    return Path(os.environ["HOME"])


def identity_file(name):
    return home_dir() / ".piqrypt" / "agents" / name / "identity.json"


# ── Steps, each run in its own process ───────────────────────────────────────


def step_imports(bridges):
    import importlib

    for name in ALL_BRIDGES:
        try:
            new = importlib.import_module("piqrypt.bridges." + name)
        except ImportError as exc:
            check(name not in bridges, f"announced bridge {name} does not import: {exc}")
            continue
        check(new is importlib.import_module("bridges." + name), f"{name}: two different modules")


def act_mcp(idf, export_to):
    from piqrypt.bridges.mcp import AuditedMCPClient

    class Client(AuditedMCPClient):
        async def _do_call_tool(self, tool_name, arguments):
            return {"ok": tool_name}

    async def run():
        async with Client(identity_file=idf) as client:
            for i in range(3):
                await client.call_tool("search", {"i": i})
            client.export_audit(export_to)

    asyncio.run(run())


def act_langchain(idf, export_to):
    from langchain_core.language_models.fake import FakeListLLM
    from langchain_core.tools import tool

    from piqrypt.bridges.langchain import PiQryptCallbackHandler

    @tool
    def add(a: int, b: int) -> int:
        """Add two integers."""
        return a + b

    handler = PiQryptCallbackHandler(identity_file=idf)
    config = {"callbacks": [handler]}
    check(add.invoke({"a": 1, "b": 2}, config=config) == 3, "the tool did not run")
    FakeListLLM(responses=["ok"]).invoke("hello", config=config)
    handler.export_audit(export_to)


def act_hermes(idf, export_to):
    from piqrypt.bridges import hermes

    hooks = {}

    class Context:
        def register_hook(self, name, function):
            hooks[name] = function

    hermes.register(Context())
    check(hooks, "the plugin registered no hook")
    hooks["on_session_start"](session_id="smoke")
    hooks["pre_tool_call"](tool_name="search", args={"q": 1})
    hooks["post_tool_call"](tool_name="search", args={"q": 1}, result="done")
    hooks["on_session_end"](session_id="smoke")


def step_act(bridge, round_number):
    export_to = str(home_dir() / f"{bridge}-{round_number}.json")
    {"mcp": act_mcp, "langchain": act_langchain, "hermes": act_hermes}[bridge](
        str(identity_file("smoke-" + bridge)), export_to
    )


def step_verify(bridge, minimum):
    import aiss

    name = "smoke-" + bridge
    identity = json.loads(identity_file(name).read_text(encoding="utf-8"))
    events = aiss.load_events(agent_name=name, agent_id=identity["agent_id"], strict=True)
    check(len(events) >= minimum, f"{bridge}: {len(events)} events stored, expected {minimum}")
    check(aiss.verify_chain(events, identity), f"{bridge}: chain does not verify")
    print(len(events))


def step_core_writer(worker):
    import aiss

    key = bytes.fromhex(os.environ["SMOKE_KEY"])
    for i in range(50):
        aiss.append_stamped_event(
            key, os.environ["SMOKE_ID"], {"w": worker, "i": i}, agent_name="core"
        )


def step_core(_):
    import aiss

    private, public = aiss.generate_keypair()
    agent_id = aiss.derive_agent_id(public)
    env = dict(os.environ, SMOKE_KEY=private.hex(), SMOKE_ID=agent_id)
    workers = [
        subprocess.Popen([*PYTHON, "--step", "core_writer", str(w)], env=env) for w in range(4)
    ]
    check([w.wait(timeout=240) for w in workers] == [0] * 4, "a concurrent writer failed")
    events = aiss.load_events(agent_name="core", agent_id=agent_id, strict=True)
    check(len(events) == 200, f"{len(events)} events of 200 kept under concurrent writes")
    check(
        aiss.verify_chain(events, aiss.export_identity(agent_id, public)), "chain does not verify"
    )

    files = [
        p
        for p in (home_dir() / ".piqrypt" / "agents" / "core").rglob("*.json")
        if p.parent.name == "plain"
    ]
    check(len(files) == 1, f"unexpected history files: {files}")
    damaged = files[0].read_bytes()[:-20]
    files[0].write_bytes(damaged)
    try:
        aiss.append_stamped_event(private, agent_id, {}, agent_name="core")
    except Exception:
        pass
    else:
        raise AssertionError("a write on a damaged history was accepted")
    check(files[0].read_bytes() == damaged, "the damaged history was modified")


# ── Driver ───────────────────────────────────────────────────────────────────


def run(env, *command, expect_success=True):
    done = subprocess.run(
        command,
        env=env,
        cwd=env["HOME"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    if expect_success and done.returncode != 0:
        raise AssertionError(
            f"{' '.join(command[1:])}\n{done.stdout[-1500:]}\n{done.stderr[-3000:]}"
        )
    return done


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bridges", default=ANNOUNCED)
    parser.add_argument("--step", nargs="+")
    args = parser.parse_args()
    bridges = [] if args.bridges == "none" else args.bridges.split(",")

    if args.step:
        installed_only()
        name, rest = args.step[0], args.step[1:]
        if name == "imports":
            step_imports(bridges)
        elif name == "act":
            step_act(rest[0], rest[1])
        elif name == "verify":
            step_verify(rest[0], int(rest[1]))
        elif name == "core_writer":
            step_core_writer(int(rest[0]))
        elif name == "core":
            step_core(None)
        return 0

    # The driver imports nothing from piqrypt: only the child processes do, in the temporary home.
    cli = Path(sysconfig.get_path("scripts")) / ("piqrypt.exe" if os.name == "nt" else "piqrypt")
    options = {"ignore_cleanup_errors": True} if sys.version_info >= (3, 10) else {}
    with tempfile.TemporaryDirectory(**options) as home:
        env = dict(
            os.environ,
            HOME=home,
            USERPROFILE=home,
            PYTHONIOENCODING="utf-8",
            PIQRYPT_TELEMETRY_ENDPOINT="pytest-no-network://telemetry",
        )
        for variable in ("PIQRYPT_AGENT_NAME", "PIQRYPT_IDENTITY_FILE", "PIQRYPT_PASSPHRASE"):
            env.pop(variable, None)
        me = (*PYTHON, "--bridges", args.bridges, "--step")

        def create(name, **kw):
            return run(
                dict(env, PIQRYPT_AGENT_NAME=name),
                str(cli),
                "identity",
                "create",
                "--non-interactive",
                **kw,
            )

        run(env, *me, "imports")
        print("ok  imports through piqrypt.bridges")
        run(env, *me, "core")
        print("ok  core: concurrent writes kept, damaged history refused")

        create("twice")
        key = Path(home) / ".piqrypt" / "agents" / "twice" / "private.key.json"
        before = key.read_bytes()
        again = create("twice", expect_success=False)
        check(
            again.returncode != 0 and key.read_bytes() == before, "an existing key was overwritten"
        )
        print("ok  core: an existing identity is never overwritten")

        for number, bridge in enumerate(bridges):
            # Free tier allows three agents: each bridge gets its own home.
            sub = Path(home) / f"b{number}"
            sub.mkdir()
            benv = dict(env, HOME=str(sub), USERPROFILE=str(sub))
            if bridge == "hermes":
                benv["PIQRYPT_AGENT_NAME"] = "smoke-hermes"
            run(
                dict(benv, PIQRYPT_AGENT_NAME="smoke-" + bridge),
                str(cli),
                "identity",
                "create",
                "--non-interactive",
            )
            run(benv, *me, "act", bridge, "1")
            first = int(run(benv, *me, "verify", bridge, "3").stdout.split()[-1])
            run(benv, *me, "act", bridge, "2")  # new process: restart
            total = int(run(benv, *me, "verify", bridge, str(first + 3)).stdout.split()[-1])
            if bridge != "hermes":  # the plugin has no export of its own
                exported = sub / f"{bridge}-2.json"
                run(benv, str(cli), "audit", str(exported))
                data = json.loads(exported.read_text(encoding="utf-8"))
                data["events"][1]["payload"]["tampered"] = True
                altered = sub / f"{bridge}-altered.json"
                altered.write_text(json.dumps(data), encoding="utf-8")
                refused = run(benv, str(cli), "audit", str(altered), expect_success=False)
                check(refused.returncode != 0, f"{bridge}: an altered export passed the audit")
            print(f"ok  {bridge}: CLI identity, actions, restart, {total} events verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
