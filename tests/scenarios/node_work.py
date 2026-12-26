"""Run from the repo root after cargo build -p factoryd -p agentd -p agent-worker.
Default: the integrated build must reject a legacy ledger without live usage.
--standalone: pre-usage snapshot only, exercise the actual local Worker end to end.
--managed: isolated Linux test container, also build gateway. No upstream required.
"""
import argparse
import hashlib
import sys
import json
import os
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time

BIN = Path("target/debug").resolve()


def request(sock, req):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(sock))
        data = json.dumps(req).encode()
        s.sendall(struct.pack("<I", len(data)) + data)
        with s.makefile("rb") as f:
            size, = struct.unpack("<I", f.read(4))
            return json.loads(f.read(size))


def verify_endpoint_pin(base):
    # Deliberately replace the socket between two requests in one CLI session.
    # Both listeners belong to this UID. The second must receive no credentials.
    path = base / "pin.sock"
    with socket.socket(socket.AF_UNIX) as first, socket.socket(socket.AF_UNIX) as replacement:
        first.bind(str(path))
        first.listen()
        first.settimeout(5)
        proc = subprocess.Popen([BIN / "factoryctl", "--jsonl", "node", "work", "pin"],
                                env={"RONGOS_FACTORY_SOCK": str(path)},
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            proc.stdin.write(b"1" * 64 + b"\n")
            proc.stdin.close()
            with first.accept()[0] as peer:
                peer.settimeout(5)
                with peer.makefile("rb") as f:
                    size, = struct.unpack("<I", f.read(4))
                    assert json.loads(f.read(size))["NodeWork"]["token"] == "1" * 64
                path.unlink()
                replacement.bind(str(path))
                replacement.listen()
                data = json.dumps({"InspectionRunning": {"task_id": "pin", "attempt": 1}}).encode()
                peer.sendall(struct.pack("<I", len(data)) + data)
            if select.select([replacement], [], [], 2)[0]:
                with replacement.accept()[0] as peer:
                    peer.settimeout(2)
                    assert peer.recv(1) == b"", "sent credentials to replacement socket"
            assert proc.wait(timeout=5) == 1
            message = proc.stdout.read()
            assert b"Err" in message and b"1" * 64 not in message
            print("PASS CLI pins factory endpoint across retries")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


def verify_metered(base, env, processes, workspace):
    """Isolated test only. Never register an account or assert exit on agentd's behalf."""
    if sys.platform != "linux" or os.getuid() != 0:
        raise RuntimeError("--managed requires an isolated Linux container running as root")
    base = base.resolve()
    for d in base.parents:
        assert d.owner() == "root" and not d.stat().st_mode & 0o022, d
    base.chmod(0o755)
    reader = 65534
    private = base / "private"
    private.mkdir(mode=0o700)
    factory = base / "factory"
    factory.mkdir(mode=0o700)
    os.chown(factory, reader, reader)
    actors = base / "actors"
    actors.write_text(f'[[actor]]\nuid={reader}\nname="reader"\nrole="developer"\n')
    actors.chmod(0o644)
    usage = base / "usage.sock"
    client = dict(socket=str(usage), gateway_uid=0, reader_uid=reader, scope="node-test",
                  generation=1, period="test", epoch=1, spaces=["dept", "sp"],
                  timeout_ms=1500, ttl_ms=8000, max_frame=65536)
    grant = dict(client=client, registrar_uid=0, expires_ms=int(time.time()*1000)+120000, owners={})
    server_cfg = private / "grant.json"
    client_cfg = base / "client.json"
    client_cfg.write_text(json.dumps(client))
    client_cfg.chmod(0o644)
    server_cfg.write_text(json.dumps(grant))
    server_cfg.chmod(0o600)
    general = base / "gateway.sock"
    gw = dict(RONGOS_GATEWAY_SOCK=str(general), RONGOS_USAGE_CONFIG=str(server_cfg),
              RONGOS_LEDGER_PATH=str(private / "ledger.json"), RONGOS_PROC_DIR=env["RONGOS_PROC_DIR"],
              RONGOS_LLM_PID_FILE=str(private / "pid"), RONGOS_LLM_ENV_FILE=str(private / "llm.env"))
    subprocess.run([BIN / "gateway", "--init-usage"], env=gw, check=True, timeout=10)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready:
        ready.bind(str(base / "ready"))
        ready.settimeout(10)
        processes.append(subprocess.Popen([BIN / "gateway"], env=dict(gw, NOTIFY_SOCKET=str(base / "ready"))))
        assert ready.recv(128).startswith(b"READY=1")
    os.chown(usage, 0, reader)
    # Isolate management access to the trusted factory; workers use a separate UID.
    runtime = base / "runtime"
    runtime.mkdir(mode=0o750)
    os.chown(runtime, 0, reader)
    runtime.chmod(0o750)
    agent = runtime / "a.sock"
    agent_env = dict(env, RONGOS_SOCK=str(agent), RONGOS_GATEWAY_SOCK=str(general),
                     RONGOS_RUNTIME_STATE=str(private / "runtime.json"),
                     RONGOS_AGENT_UID="65533", RONGOS_AGENT_GID="65533",
                     RONGOS_AGENT_LOG_DIR=str(private / "logs"))
    f = factory / "f.sock"
    control = dict(env, RONGOS_SOCK=str(agent), RONGOS_FACTORY_SOCK=str(f),
                   RONGOS_FACTORY_USAGE_CONFIG=str(client_cfg), RONGOS_FACTORY_STATE=str(factory / "state.json"),
                   RONGOS_MEMORY_ROOT=str(factory / "memory"), RONGOS_FACTORY_TOKENS=str(factory / "tokens"),
                   RONGOS_FACTORY_MEMBERSHIPS=str(factory / "members"))
    run_as_reader = dict(user=reader, group=reader, extra_groups=[])
    for name, endpoint, settings, user in [("agentd", agent, agent_env, {}), ("factoryd", f, control, run_as_reader)]:
        p = subprocess.Popen([BIN / name], env=settings, **user)
        processes.append(p)
        for _ in range(250):
            assert p.poll() is None, name
            if endpoint.is_socket():
                break
            time.sleep(.02)
        assert endpoint.is_socket(), endpoint
    assert request(agent, "List") == {"List": []}, "fresh runtime required"
    for kind, name, parent, quota in [("department", "dept", "-", "1000000"), ("project", "sp", "dept", "500")]:
        subprocess.run([BIN / "factoryctl", "space", "create", kind, name, name, parent, quota], env=control, check=True)
    assert request(f, {"SpaceSetBudget": {"space_id":"dept", "token_budget":1000000}}) == "Ok"
    subprocess.run([BIN / "factoryctl", "team", "set", "qa", "sp", "main", "dept"], env=control, check=True)
    token = request(f, {"NodeRegister": {"node_id":"local", "capacity":1, "teams":["qa"],
                                       "sandbox_active":True}})["NodeRegistered"]["token"]
    subprocess.run([BIN / "factoryctl", "task", "inspect", "scan", "sp", "main", "qa", str(workspace)],
                   env=control, check=True)
    def budget():
        return request(f, {"SpaceBudget": {"space_id":"sp"}})

    def work():
        proc = subprocess.run([BIN / "factoryctl", "--jsonl", "node", "work", "local"], env=control,
                              input=token, text=True, capture_output=True, timeout=15, **run_as_reader)
        assert proc.returncode == 1 and token not in proc.stdout
        return json.loads(proc.stdout)["Err"]

    assert "Err" not in budget(), "initial projection unavailable"
    server_cfg.rename(private / "withdrawn")
    assert work()["code"] == 11
    assert request(agent, "List") == {"List": []}
    (private / "withdrawn").rename(server_cfg)
    assert "Err" not in budget(), "projection did not recover"
    print("PASS live usage, authorization withdrawal and recovery")
    # With no authorized log bridge the reader cannot take the registrar's
    # identity. Assert actual refusal, not a fabricated successful receipt.
    refused = work()
    assert refused == {"code":1, "message":"inspection output unavailable"}, refused
    # Fixed test inventory: fresh isolated runtime, no prior AID, exactly one
    # permitted launch in sp. No owner is derived from a submitted agent label.
    grant["owners"] = {"1": "sp"}
    server_cfg.write_text(json.dumps(grant))
    assert request(f, "TaskList")["Tasks"][0]["state"] == "queued"
    status = request(agent, {"Wait": {"aid":1}})["Status"]
    assert status["code"] == 0 and status["reason"] == "Normal", status
    for _ in range(100):
        if "Err" not in budget():
            break
        time.sleep(.03)
    else:
        raise AssertionError("no authenticated terminal usage after Worker exit")
    raw = (factory / "state.usage-v1" / "committed.json").read_bytes()
    assert raw[:64].decode() == hashlib.sha256(raw[64:]).hexdigest()
    checkpoint = json.loads(raw[64:])
    account = checkpoint["accounts"]["1"]
    assert account["space"] == "sp" and account["limit"] == 500
    assert account["settled_seq"] > account["instance"] and account["pending"] == 0
    bound = [r for r in checkpoint["reservations"].values() if r["aid"] == 1]
    assert len(bound) == 1 and bound[0]["after_seq"] < account["instance"]
    print("PASS managed account bound and settled, independent reader denied Logs; no task receipt")


def run(base, mode):
    processes = []
    ws = (base / "workspaces" / "approved").resolve()
    ws.mkdir(parents=True)
    for name in ("a", "b"):
        (ws / name).write_bytes(b"private")
    bundle = base / "worker"
    bundle.mkdir()
    shutil.copy2(BIN / "worker", bundle / "agent")
    shutil.copy2("agents/worker/manifest.toml", bundle)
    (base / "ledger").write_text("{}")
    (base / "actors").write_text(
        f'[[actor]]\nuid={os.getuid()}\nname="operator"\nrole="admin"\n' if os.getuid() else "")
    env = {"RONGOS_" + key: str(base / filename) for key, filename in {
        "FACTORY_SOCK": "f.sock", "SOCK": "a.sock", "GATEWAY_SOCK": "missing.sock",
        "FACTORY_ACTORS": "actors", "FACTORY_TOKENS": "tokens", "FACTORY_MEMBERSHIPS": "members",
        "FACTORY_STATE": "state.json", "MEMORY_ROOT": "memory", "APP_REGISTRY": "apps",
        "GATEWAY_LEDGER": "ledger", "SHARED_ROOT": "shared", "WORKSPACES_ROOT": "workspaces",
        "TOOLS_DIR": "tools", "AGENT_LOG_DIR": "logs", "PROC_DIR": "proc",
        "RUNTIME_STATE": "runtime.json",
    }.items()}
    env["RONGOS_WORKER_BUNDLE"] = str(bundle.resolve())
    env["RONGOS_CGROUP"] = "off"

    def start(binary, sock):
        p = subprocess.Popen([BIN / binary], env=env)
        processes.append(p)
        for _ in range(250):
            assert p.poll() is None, binary
            if (base / sock).is_socket():
                return
            time.sleep(.02)
        raise TimeoutError(binary)

    def ctl(*args, token=""):
        proc = subprocess.run([BIN / "factoryctl", "--jsonl", *args], env=env, input=token,
                              text=True, capture_output=True, timeout=12)
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        return json.loads(proc.stdout)

    try:
        if mode.managed:
            return verify_metered(base, env, processes, ws)
        start("agentd", "a.sock")
        start("factoryd", "f.sock")
        ctl("space", "create", "department", "dept", "Dept", "-", "1000000")
        ctl("space", "create", "project", "sp", "Project", "dept", "500")
        assert request(base / "f.sock", {"SpaceSetBudget": {
            "space_id": "dept", "token_budget": 1000000}}) == "Ok"
        ctl("team", "set", "qa", "sp", "main", "dept")
        token = ctl("node", "register", "local", "1", "qa")["NodeRegistered"]["token"]
        ctl("task", "inspect", "scan", "sp", "main", "qa", str(ws))
        if not mode.standalone:
            refused = request(base / "f.sock", {"NodeWork": {"node_id":"local", "token":token, "cursor":None}})
            assert refused.get("Err", {}).get("code") == 11, refused
            assert request(base / "f.sock", "TaskList")["Tasks"][0]["state"] == "queued"
            assert request(base / "a.sock", "List") == {"List": []}
            print("PASS integrated admission rejects a legacy empty ledger without projection")
            return
        result = ctl("node", "work", "local", token=token)["TaskResult"]
        assert result["status"] == "accepted", result
        item = result["result"]
        assert (item["task_id"], item["attempt"], item["node_id"]) == ("scan", 1, "local")
        summary = "snapshot-v1 files=2 bytes=14 duplicates=1 redundant_bytes=7"
        assert item["summary"] == summary, item
        assert item["digest"] == hashlib.sha256(summary.encode()).hexdigest()
        assert ctl("node", "work", "local", "scan", "1", token=token)["TaskResult"] == result
        assert len(list((base / "logs").glob("*.log"))) == 1
        sock = base / "f.sock"

        def step(secret, cursor=None, node="local"):
            return request(sock, {"NodeWork": {"node_id": node, "token": secret, "cursor": cursor}})

        def approve(task):
            ctl("task", "inspect", task, "sp", "main", "qa", str(ws))

        def refused(response):
            assert "Err" in response, response
            assert token not in str(response)

        def restart():
            old = processes.pop()
            old.terminate()
            old.wait(timeout=5)
            sock.unlink(missing_ok=True)
            start("factoryd", "f.sock")

        other = ctl("node", "register", "other", "2", "qa")["NodeRegistered"]["token"]
        refused(step(other, ["scan", 1], "other"))
        refused(step("0" * 64))
        refused(step(token, ["scan", 2]))
        no_sandbox = ctl("node", "register", "unsafe", "1", "qa", "false")["NodeRegistered"]["token"]
        refused(step(no_sandbox, node="unsafe"))
        approve("retry")
        refused(request(sock, {"TaskClaim": {"node_id": "local", "token": token}}))
        first = step(token)
        assert first == {"InspectionRunning": {"task_id": "retry", "attempt": 1}}, first
        assert step(token) == first  # reconnect without the claim response
        refused(request(sock, {"TaskResultSubmit": {"node_id": "local", "token": token,
                "task_id": "retry", "attempt": 1, "summary": "forged", "digest": "fake"}}))
        ctl("node", "revoke", "local")
        refused(step(token, ["retry", 1]))
        second = ctl("node", "work", "other", token=other)["TaskResult"]["result"]
        assert second["attempt"] == 2 and second["task_id"] == "retry", second
        assert second["digest"] == item["digest"]
        assert len(list((base / "logs").glob("*.log"))) == 3
        print("PASS authentication, duplicate claim, forgery, revocation and reassignment")

        approve("drift")
        (ws / "a").write_bytes(b"changed")
        restart()
        assert "snapshot" in step(other, node="other")["Err"]["message"]
        (ws / "a").unlink()
        (ws / "a").symlink_to((base / "actors").resolve())
        refused(step(other, node="other"))
        (ws / "a").unlink()
        (ws / "a").write_bytes(b"private")
        assert step(other, node="other")["InspectionRunning"]["attempt"] == 1
        ctl("task", "cancel", "drift", "cancel approved work")
        refused(step(other, ["drift", 1], "other"))
        assert step(other, ["retry", 2], "other")["TaskResult"]["result"] == second
        print("PASS persisted approval, path containment, cancellation and durable receipt")

        approve("pending")
        assert step(other, node="other")["InspectionRunning"]["attempt"] == 1
        restart()
        refused(step(other, ["pending", 1], "other"))
        resumed = ctl("node", "work", "other", token=other)["TaskResult"]["result"]
        assert resumed["task_id"] == "pending" and resumed["attempt"] == 2
        approve("rotated")
        assert step(other, node="other")["InspectionRunning"]["attempt"] == 1
        fresh = ctl("node", "register", "other", "2", "qa")["NodeRegistered"]["token"]
        refused(step(other, ["rotated", 1], "other"))
        refused(step(fresh, ["rotated", 1], "other"))
        assert ctl("node", "work", "other", token=fresh)["TaskResult"]["result"]["attempt"] == 2
        refused(step(fresh, ["retry", 2], "other"))
        print("PASS restart recovery and credential rotation")
        # Lose the response at the socket boundary. Verify durable completion
        # independently, then fetch the same receipt by task and attempt.
        approve("lost")
        assert step(fresh, node="other")["InspectionRunning"]["attempt"] == 1
        data = json.dumps({"NodeWork": {"node_id": "other", "token": fresh,
                                        "cursor": ["lost", 1]}}).encode()
        for _ in range(100):
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(str(sock))
                s.sendall(struct.pack("<I", len(data)) + data)
                # Let the daemon authenticate the live peer. Discard every
                # response unread, including the one after durable settlement.
                assert select.select([s], [], [], 5)[0]
            time.sleep(.03)
            tasks = request(sock, "TaskList")["Tasks"]
            if any(t["task_id"] == "lost" and t["state"] == "completed" for t in tasks):
                break
        else:
            raise AssertionError((tasks, step(fresh, ["lost", 1], "other")))
        count = len(list((base / "logs").glob("*.log")))
        recovered = ctl("node", "work", "other", "lost", "1", token=fresh)["TaskResult"]
        assert recovered["result"]["digest"] == item["digest"]
        assert len(list((base / "logs").glob("*.log"))) == count
        print("PASS socket disconnect during result delivery")

        approve("loop1")
        approve("loop2")
        loop = subprocess.Popen([BIN / "factoryctl", "--jsonl", "node", "work", "other", "--loop"],
                                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        processes.append(loop)
        loop.stdin.write((fresh + "\n").encode())
        loop.stdin.close()
        for task_id in ("loop1", "loop2"):
            assert select.select([loop.stdout], [], [], 10)[0], "loop timed out"
            receipt = json.loads(loop.stdout.readline())["TaskResult"]["result"]
            assert receipt["task_id"] == task_id and receipt["attempt"] == 1
        ctl("node", "revoke", "other")
        assert loop.wait(timeout=5) == 1
        assert "Err" in json.loads(loop.stdout.readline())
        assert len(list((base / "logs").glob("*.log"))) == count + 2
        print("PASS continuous loop stops on revocation")
        # A bad or missing report must never commit or pin a failed attempt.
        new_token = ctl("node", "register", "last", "1", "qa")["NodeRegistered"]["token"]
        approve("bad-output")
        before = set((base / "logs").glob("*.log"))
        assert step(new_token, node="last")["InspectionRunning"]["attempt"] == 1
        for _ in range(100):
            created = set((base / "logs").glob("*.log")) - before
            if created and next(iter(created)).read_bytes().endswith(b"\n"):
                break
            time.sleep(.02)
        assert len(created) == 1
        next(iter(created)).write_bytes(b"fake report\n")
        for _ in range(100):
            resp = step(new_token, ["bad-output", 1], "last")
            if "InspectionRunning" not in resp:
                break
            time.sleep(.02)
        refused(resp)
        assert "output" in resp["Err"]["message"]
        states = {t["task_id"]: t["state"] for t in request(sock, "TaskList")["Tasks"]}
        assert states["bad-output"] == "queued", states
        clean = ctl("node", "work", "last", token=new_token)["TaskResult"]["result"]
        assert clean["attempt"] == 2 and clean["digest"] == item["digest"]
        print("PASS invalid runtime report and clean retry")
        foreign = ctl("node", "register", "foreign", "1", "other-team")["NodeRegistered"]["token"]
        def manual(task_id):
            return request(sock, {"TaskResultSubmit": {"node_id": "foreign", "token": foreign,
                                 "task_id": task_id, "attempt": 1, "summary": "test", "digest": "test"}})
        assert manual("scan") == manual("missing")
        approve("regrant")
        assert step(new_token, node="last")["InspectionRunning"]["attempt"] == 1
        ctl("team", "set", "qa", "unrelated", "main", "dept")
        ctl("team", "set", "qa", "sp", "main", "dept")
        assert "stale" in step(new_token, ["regrant", 1], "last")["Err"]["message"]
        clean = ctl("node", "work", "last", token=new_token)["TaskResult"]["result"]
        assert clean["attempt"] == 2 and clean["task_id"] == "regrant"
        print("PASS indistinguishable manual denial and transient team revocation")
        print("PASS local Worker and replay", item["digest"])
    finally:
        for process in reversed(processes):
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--standalone", action="store_true")
    group.add_argument("--managed", action="store_true")
    mode = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        base = Path(tmp).relative_to(Path.cwd()) if Path(tmp).is_absolute() else Path(tmp)
        verify_endpoint_pin(base)
        run(base, mode)
