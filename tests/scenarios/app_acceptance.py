"""Exercise the real clients over a private Unix socket, with no Portal server."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import tempfile
import tarfile
import io
import time

repo = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('bins', type=Path)
parser.add_argument('--cli-only', action='store_true')
args = parser.parse_args()
bins = args.bins.resolve()
app_id = 'org.example.acceptance'


def run(*argv, code=0):
    result = subprocess.run(argv, cwd=root, env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode == code, (argv, result.returncode, result.stdout, result.stderr)
    return result.stdout


def ctl(*args, code=0, stdin=None):
    proc = subprocess.run([bins/'factoryctl', '--jsonl', *args], input=stdin, env=env, cwd=root,
                          capture_output=True, text=True, timeout=15)
    assert proc.returncode == code, (args, proc.returncode, proc.stdout, proc.stderr)
    assert len(proc.stdout.splitlines()) == 1, (args, proc.stdout, proc.stderr)
    value = json.loads(proc.stdout)
    if code:
        assert 'Err' in value, value
    return value


def portal_parity():
    html = (repo/'factory/web/index.html').read_text()
    calls = re.findall(r"\bapi\(\s*([^,\n]+),\s*['\"](POST|PUT|PATCH|DELETE)['\"]", html)
    routes = set()
    for path, method in calls:
        if path.endswith('+ kind'):
            for action in re.findall(r"wfAct\('([^']+)'", html):
                routes.add((method, '/api/v1/workflows/'+action))
        elif path.startswith("'/api/v1/tickets/'+"):
            for op in re.findall(r"ticketAction\('([^']+)'", html):
                routes.add((method, '/api/v1/tickets/'+('delegate' if op == 'revoke' else op)))
        else:
            routes.add((method, path.strip("'\"")))
    # Include direct fetch calls, including POST queries behind conditional expressions.
    for path, options in re.findall(r"\bfetch\(([^,\n]+),\s*\{\s*method:([^,\n]+)", html):
        if "'POST'" not in options:
            continue
        if path == "'/api/v1/knowledge/'+path":
            for op in re.findall(r"queryKnowledge\('([^']+)'", html):
                routes.add(('POST', '/api/v1/knowledge/'+op))
        else:
            routes.add(('POST', re.search(r"'(/api/v1/[^']+)'", path).group(1)))
    scope = dict(organization='alpha', space_id='dept')
    commands = {
        'spaces': ('space', 'create', 'department', 'dept', 'Department', '-', '500'),
        'workflows/approve': ('workflow', 'approve', 'absent'),
        'workflows/reject': ('workflow', 'reject', 'absent', 'review'),
        'price': ('price', 'simple', 'main', '1'),
        'compliance/desensitize': ('compliance', 'desensitize'),
        'models/route': ('model', 'route', 'local-only'),
        'models/use': ('model', 'use', 'none'),
        'models/upstream': ('model', 'upstream', 'openai', 'http://127.0.0.1:1/v1', 'fixture'),
        'operations/query': ('operations', 'report', '--json', '{}'),
        'workbench': ('workbench', '--json', '"MarketListing"'),
        'requirements/confirm': ('requirements', 'confirm', 'alpha', 'absent', '1', 'absent-0001'),
        'knowledge/change': ('knowledge', 'change', '--json', json.dumps(dict(scope, kind='skill', id='missing', version=1, op='test'))),
        'knowledge/list': ('knowledge', 'list', '--json', json.dumps(scope)),
        'knowledge/history': ('knowledge', 'history', '--json', json.dumps(dict(scope, workflow_id='missing'))),
        'tickets/open': ('ticket', 'open', 'one', 'dept', 'test', 'details'),
        'tickets/triage': ('ticket', 'triage', 'one', 'ops'),
        'tickets/delegate': ('ticket', 'delegate', 'one', 'unassigned'),
        'tickets/resolve': ('ticket', 'resolve', 'one', 'done'),
        'tickets/reject': ('ticket', 'reject', 'one', 'needs-rework'),
        'tickets/close': ('ticket', 'close', 'one'),
        'tickets/history': ('ticket', 'history', 'one'),
    }
    expected = {('POST', '/api/v1/'+p) for p in commands}
    assert routes == expected, routes ^ expected
    for path, argv in commands.items():
        if path.startswith('workflows/'):
            assert ctl(*argv, code=1)['Err']['code'] == 3
        elif path == 'requirements/confirm':
            assert ctl(*argv, code=1)['Err']['code'] == 3  # missing requirement set
        elif path in ('tickets/delegate', 'knowledge/change', 'knowledge/list', 'knowledge/history'):
            # Well-formed commands reach the service, but this fixture has no organization.
            assert ctl(*argv, code=1)['Err']['code'] == 1
        elif path == 'tickets/close':
            assert 'Ticket' in ctl('ticket', 'resolve', 'one', 'fixed')
            assert 'Ticket' in ctl(*argv)
        elif path == 'tickets/history':
            assert 'TicketHistory' in ctl(*argv)
        elif path.startswith('models/'):
            assert ctl(*argv)['ok']
        elif path.startswith('compliance/'):
            assert ctl(*argv, stdin='hello')['clean']
        else:
            ctl(*argv)
    assert 'dept' in [s['id'] for s in ctl('space', 'ls')['Spaces']]
    assert ctl('workflow', 'ls')['Workflows'] == []
    assert ctl('tool', 'health')['ToolHealth'] == []
    assert ctl('asset', 'search')['Assets'] == []
    assert ctl('audit', 'ls')['Audits']
    assert ctl('model', 'status')['available']
    assert 'local-only' in (root/'gateway.env').read_text()
    for cmd in ['app reload', 'ticket ls', 'efficiency', 'sbom', 'req-specialists', 'requirements list']:
        ctl(*cmd.split())
    ctl('invalid', code=2)
    print(f'PASS {len(routes)} Portal write routes, JSONL, read commands and error exits')


def bundle(version, health='bundle_integrity'):
    path = root/(version+'.app')
    contents = path/'Contents'
    (contents/'MacOS').mkdir(parents=True)
    (contents/'Tools').mkdir()
    for directory in ['Skills', 'Rules', 'PlugIns', 'Agents/echo']:
        (contents/directory).mkdir(parents=True)
    (contents/'Skills/plan.md').write_text('Planning instructions')
    (contents/'Rules/review.md').write_text('Review policy')
    (contents/'PlugIns/main.toml').write_text('id = "main"\nslots = ["scm.git"]\n')
    (contents/'Agents/echo/manifest.toml').write_text('name = "echo"\nentry = "agent"\n')
    entry = contents/'Agents/echo/agent'
    entry.write_text('#!/bin/sh\nexit 0\n')
    entry.chmod(0o755)
    exe = contents/'MacOS/server'
    exe.write_text('#!/bin/sh\nexit 1\n')
    exe.chmod(0o755)
    (contents/'Tools/git.toml').write_text('''id = "git"
name = "Git tools"
stage = "dev_build"
slot = "scm.git"
version = "1.2.3"
[transport]
kind = "mcp_stdio"
command = "Contents/MacOS/server"
root = "workspace"
[policy]
default_wall_ms = 1234
[[methods]]
name = "status"
kind = "read"
[methods.args_schema]
type = "object"
additionalProperties = false
''')
    (contents/'Info.plist').write_bytes(plistlib.dumps(dict(
        CFBundleIdentifier=app_id, CFBundleName='Acceptance', CFBundleVersion=version,
        CFBundlePackageType='APPL', RongOSArchitectures=[{'arm64':'aarch64'}.get(platform.machine(),platform.machine())],
        RongOSMainExecutable='Contents/MacOS/server', RongOSCapabilities=[], RongOSHealthCheck=health,
        RongOSContentDigest={f.relative_to(path).as_posix():hashlib.sha256(f.read_bytes()).hexdigest()
                             for f in contents.rglob('*') if f.is_file()},
        RongOSAgents=['Contents/Agents/echo'], RongOSSkills=['Contents/Skills/plan.md'],
        RongOSRules=['Contents/Rules/review.md'], RongOSFactoryLines=['Contents/PlugIns/main.toml'],
        RongOSTools=['Contents/Tools/git.toml'])))
    return path


def lifecycle():
    def manager(*argv, code=0):
        return json.loads(run(bins/'rongos-app', '--jsonl', *argv, code=code))
    def plugins(version=None):
        report = ctl('app', 'reload')['AppReload']
        assert report['loaded_apps'] == ([app_id] if version else []), report
        assert report['loaded_plugins'] == int(version is not None), report
        tools = ctl('tool', 'ls')['Tools']
        assert [t['slot'] for t in tools] == (['scm.git'] if version else [])
        resources = ctl('app', 'resources')['AppResources']
        assert {r['kind'] for r in resources} == ({'agent','skill','rule','line'} if version else set())
        assert all(r['app_id'] == app_id and r['version'] == version for r in resources)
    install = repo/'deploy/install-app.sh'
    uninstall = repo/'deploy/uninstall-app.sh'
    one, two, bad = bundle('1.0.0'), bundle('2.0.0'), bundle('3.0.0', 'service_declared')
    manager('register', one)
    manager('verify', app_id)
    run(install, one)
    first = manager('info', app_id)
    assert first['service_state'] == 'installed' and not first['enabled']
    plugins()
    data = root/'var/lib/rongos/apps'/app_id/'keep'
    data.write_text('persistent')
    config = root/'etc/rongos/apps'/app_id/'service.env'
    config.write_text('LOCAL=1\n')
    manager('enable', app_id)
    plugins('1.0.0')
    run(install, two)
    second = manager('doctor', app_id)
    assert second['version'] == '2.0.0' and second['enabled']
    plugins('2.0.0')
    assert manager('upgrade', bad, code=1)['error_code'] == 'health_check_failed'
    assert manager('doctor', app_id)['digest'] == second['digest']
    plugins('2.0.0')
    manager('rollback', app_id)
    assert manager('doctor', app_id)['digest'] == first['digest']
    plugins('1.0.0')
    assert config.read_text() == 'LOCAL=1\n'
    manager('disable', app_id)
    plugins()
    run(uninstall, app_id)
    assert not (root/'Applications'/(app_id+'.app')).exists()
    assert data.read_text() == 'persistent'
    assert manager('info', app_id, code=1)['error_code'] == 'unknown_app'
    image = root/'release.rapp'
    run(repo/'packaging/build-rongos-rapp.sh', '--output', image, '--bundle', one)
    broken = root/'broken.rapp'
    with tarfile.open(image) as source, tarfile.open(broken, 'w:gz') as out:
        for member in source:
            stream = source.extractfile(member) if member.isfile() else None
            if member.name.endswith('/MacOS/server'):
                stream = io.BytesIO(b'x'*member.size)
            out.addfile(member, stream)
    run(install, broken, code=1)
    assert not (root/'Applications'/(app_id+'.app')).exists()
    run(install, image)
    assert manager('info', app_id)['digest'] == first['digest']
    run(uninstall, app_id)
    assert data.read_text() == 'persistent'
    assert manager('install', image)['app_id'] == app_id
    run(repo/'packaging/build-rongos-rapp.sh', '--output', image, '--bundle', two)
    assert manager('upgrade', image)['version'] == '2.0.0'
    manager('remove', app_id)
    print('PASS Bundle registration, discovery, upgrade, health failure, rollback, disable, removal and offline install')


with tempfile.TemporaryDirectory(prefix='ros-app-', dir='/tmp') as tmp:
    root = Path(tmp)
    env = {'HOME':tmp, 'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', 'SKIP_SYSTEMD':'1',
           'RONGOS_APP_ROOT':tmp, 'RONGOS_APP_BIN':str(bins/'rongos-app'), 'RONGOS_MODEL_BIN':str(bins/'rongos-model')}
    for key, path in dict(FACTORY_SOCK='factory.sock', FACTORY_STATE='factory/state.json', FACTORY_ACTORS='actors.toml',
                          FACTORY_TOKENS='tokens.toml', TOOLS_DIR='tools', SHARED_ROOT='shared', WORKSPACES_ROOT='workspaces',
                          APP_REGISTRY='var/lib/rongos/apps/registry.json', PROC_DIR='proc', MODEL_ROOT='models',
                          MODEL_LOG_DIR='logs', MODEL_RUN_DIR='run', GATEWAY_ENV='gateway.env', LLM_ENV_FILE='gateway.env',
                          LLM_PID_FILE='gateway.pid', GATEWAY_LEDGER='ledger').items():
        env['RONGOS_'+key] = str(root/path)
    for path in ('factory','tools','shared','workspaces','models','logs','run'):
        (root/path).mkdir()
    (root/'gateway.env').touch()
    if os.getuid():
        (root/'actors.toml').write_text(f'[[actor]]\nuid = {os.getuid()}\nname = "tester"\nrole = "admin"\n')
    factory = subprocess.Popen([bins/'factoryd'], env=env, cwd=root)
    try:
        deadline = time.monotonic()+8
        while not (root/'factory.sock').is_socket():
            if factory.poll() is not None or time.monotonic() > deadline:
                raise SystemExit('factoryd startup failed')
            time.sleep(.05)
        portal_parity()
        if not args.cli_only:
            lifecycle()
    finally:
        factory.terminate()
        factory.wait(timeout=5)
