#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
cargo build --offline --quiet --manifest-path "$repo/Cargo.toml" -p agentd -p gateway -p agsh -p agent-echo -p rongos-model -p rongos-app
python3 -I - "${CARGO_TARGET_DIR:-$repo/target}/debug" "$repo/agents/echo/manifest.toml" <<'PY'
import contextlib, http.client, os, re, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

bins = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir='/tmp', prefix='ros-sys-') as tmp, contextlib.ExitStack() as stack:
    root = Path(tmp)
    for name in ('agentd', 'agsh', 'gateway', 'rongos-model'):
        shutil.copy2(bins/name, root/name)
    agent = root/'echo'
    agent.mkdir()
    shutil.copy2(sys.argv[2], agent/'manifest.toml')
    shutil.copy2(bins/'echo', agent/'agent')
    env = {'PATH': '/usr/bin:/bin', 'HOME': tmp, 'RONGOS_CGROUP':'off', 'RONGOS_NL':'mock'}
    for key, leaf in dict(SOCK='agent.sock', GATEWAY_SOCK='gateway.sock', PROC_DIR='proc',
                          LLM_ENV_FILE='gateway.env', LLM_PID_FILE='gateway.pid', LEDGER_PATH='ledger',
                          AUDIT_LOG='agents.log', GATEWAY_AUDIT_LOG='gateway.log', MODEL_ROOT='models',
                          MODEL_RUN_DIR='run', MODEL_LOG_DIR='logs', GATEWAY_ENV='gateway.env',
                          APP_REGISTRY='var/lib/rongos/apps/registry.json', FACTORY_SOCK='factory.sock').items():
        env['RONGOS_'+key] = str(root/leaf)
    with socket.socket() as a, socket.socket() as g:
        for listener in (a, g):
            listener.bind(('127.0.0.1', 0))
        ports = [s.getsockname()[1] for s in (a, g)]
    env['RONGOS_METRICS_ADDR'], env['RONGOS_GATEWAY_METRICS_ADDR'] = [f'127.0.0.1:{p}' for p in ports]
    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    processes = []
    for name in ('gateway', 'agentd'):
        proc = subprocess.Popen([root/name], cwd=root, env=env)
        stack.callback(stop, proc)
        processes.append(proc)
    def probe(port, path):
        client = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
        try:
            client.request('GET', path)
            resp = client.getresponse()
            assert resp.status == 200, resp.status
            return resp.read().decode()
        finally:
            client.close()
    def healthy():
        assert all(p.poll() is None for p in processes)
        for port in ports:
            assert probe(port, '/healthz').strip() == 'ok'
        assert 'rongos_gateway_llm_calls_total ' in probe(ports[1], '/metrics')
        return probe(ports[0], '/metrics')
    deadline = time.monotonic()+10
    while True:
        try:
            if all((root/s).is_socket() for s in ['agent.sock', 'gateway.sock']):
                healthy()
                break
        except OSError:
            pass
        if time.monotonic() > deadline or any(p.poll() is not None for p in processes):
            raise SystemExit('system daemons failed to start')
        time.sleep(.05)
    def shell(line):
        return subprocess.check_output([root/'agsh', '-c', line], env=env, cwd=root, timeout=10, text=True)
    shell('agent ls')
    aid = re.search(r'spawned aid=(\d+)', shell(f'agent spawn {agent}')).group(1)
    assert 'code=0' in shell('agent wait '+aid)
    assert 'rongos_agent_spawns_total 1\n' in healthy()
    subprocess.run([root/'rongos-model', 'status'], cwd=root, env=env, timeout=10, check=True)
    for path in ('Applications', 'var/lib/rongos/apps', 'var/lib/rongos/factory', 'factory.sock', 'factory/web'):
        assert not (root/path).exists(), path
    # An invalid optional Bundle must not disturb the existing daemons.
    broken = root/'broken.app'
    broken.mkdir()
    failed = subprocess.run([bins/'rongos-app', '--root', root, '--jsonl', 'verify', broken],
                            cwd=root, env=env, stdout=subprocess.PIPE, timeout=10)
    assert failed.returncode and b'"status":"error"' in failed.stdout
    healthy()
    shell('agent ls')
    print('PASS system-only startup, health, metrics, spawn/wait and isolation after App failure')
PY
