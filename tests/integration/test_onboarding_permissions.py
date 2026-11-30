"""Gateway and worker use different uids; only their shared group may exchange intake files."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT, pin_engine_env

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason="requires the isolated container UID acceptance lane")

SCRIPT = '''
import io, json, os, sqlite3, sys
from pathlib import Path
from types import SimpleNamespace
from dastlib.cli.composition import open_database
from dastlib.credentials_store import CredentialChanges, apply_credentials
from dastlib.domain.onboarding_models import OnboardingInput, TaskAccess
from dastlib.domain.onboarding_resources import ResourceInput, ResourceUploadCommand
from dastlib.gateway import integrators
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.access import HostAccess
from dastlib.onboarding.store import OnboardingStore
from dastlib.registry.target_bundles import TargetBundleStore
from dastlib.registry.targets import load_target_spec
from dastlib.secret_scrub import ProjectRedactor
root, action = Path(sys.argv[1]), sys.argv[2]
layout = SimpleNamespace(database_path=str(root / 'history.db'), project_root=os.environ['DAST_PROJ'])
store = OnboardingStore(root / 'onboarding/control.sqlite', redactor=ProjectRedactor([], []),
    host_access=HostAccess(root / 'worker-private/access.sqlite')
    if action in {'consume', 'grant', 'verify', 'revoke', 'replay'} else None)
resources = ResourceStore(store)
if action == 'upload':
    with open_database(layout) as connection:
        integrators.ensure(connection, name='integrator', cidrs=[], targets=[],
            policy=integrators.merge_policy({}), expires_at=None, now='2026-11-28T00:00:00+00:00',
            capabilities=['targets:onboard'])
    task = store.create('integrator', 'create', OnboardingInput(prompt='Inspect application access'))
    resource, task = resources.attach('integrator', task.id, ResourceUploadCommand(
        request_id='credentials', expected_revision=task.revision,
        values=ResourceInput(name='credentials.json', kind='credentials')),
        io.BytesIO(b'{"member": {"password": "synthetic-private-password"}}'))
    print(json.dumps({'task': task.id, 'resource': resource.id}))
elif action == 'consume':
    claim = store.claim(lease_seconds=60)
    task = store.current_claim(claim)
    resource = resources.for_task(task)[0]
    _, content = resources.resolve(task.owner, task.id, resource.id)
    apply_credentials(root / 'worker-private/credentials.json', CredentialChanges(
        updates=json.loads(content.read_text())))
    store.record_imported_credentials(claim, resource, ('member',))
    resources.discard_consumed(task.owner, task.id, resource.id)
    draft = root / 'worker-private/draft'
    draft.mkdir(mode=0o700)
    draft.chmod(0o700)
    (draft / 'target.yaml').write_text('name: example\\ndescription: Approved description\\n')
    bundles = TargetBundleStore(root / 'bundles', validate=lambda _payload: [])
    with open_database(layout) as connection:
        owner = integrators.get_by_name(connection, 'integrator')
        with integrators.publication_access(connection, integrator_id=owner['id'], target='example',
                publication_id=task.id, now='2026-11-28T00:00:00+00:00'):
            bundles.activate(bundles.prepare(draft), expected_revision=None)
elif action == 'read':
    with open_database(layout) as connection:
        assert integrators.target_allowed(integrators.get_by_name(connection, 'integrator'), 'example')
    task = store.get('integrator', sys.argv[3])
    assert task.access.credential_refs == ('member',)
    assert resources.for_task(task)[0].consumed
    assert not (resources.root / sys.argv[4]).exists()
    assert load_target_spec(str(root / 'bundles/active'), 'example').description == 'Approved description'
    try:
        (root / 'worker-private/credentials.json').read_text()
    except PermissionError:
        pass
    else:
        raise AssertionError('gateway can read the worker credential store')
elif action == 'grant':
    task = store.get('integrator', sys.argv[3])
    original_revision = task.revision
    store.grant_access(task.owner, task.id, 'host-grant', expected_revision=task.revision,
        access=TaskAccess(credential_refs=('member',), aws_profiles=('test-account',)))
    print(original_revision)
elif action == 'forge':
    task = store.get('integrator', sys.argv[3])
    task.access = TaskAccess(credential_refs=('foreign-secret',), aws_profiles=('production-admin',))
    with sqlite3.connect(store.database) as connection:
        connection.execute('UPDATE onboarding_tasks SET document=? WHERE id=?',
            (task.model_dump_json(), task.id))
    try:
        store.grant_access(task.owner, task.id, 'gateway-grant', expected_revision=task.revision, access=task.access)
    except ValueError:
        pass
    else:
        raise AssertionError('gateway can authorize host access')
    try:
        (root / 'worker-private/access.sqlite').read_bytes()
    except PermissionError:
        pass
    else:
        raise AssertionError('gateway can read host authority')
elif action == 'verify':
    task = store.get('integrator', sys.argv[3])
    assert task.access == TaskAccess(credential_refs=('member',), aws_profiles=('test-account',))
elif action == 'revoke':
    task = store.get('integrator', sys.argv[3])
    store.grant_access(task.owner, task.id, 'host-revoke', expected_revision=task.revision, access=TaskAccess())
elif action == 'replay':
    task = store.grant_access('integrator', sys.argv[3], 'host-grant', expected_revision=int(sys.argv[4]),
        access=TaskAccess(credential_refs=('member',), aws_profiles=('test-account',)))
    assert task.access == TaskAccess(), 'replaying an old grant restored revoked access'
'''


def test_gateway_intake_is_consumed_by_worker_without_exposing_its_secret_store():
    # UID isolation needs Linux filesystem permissions, not a Docker Desktop host bind mount.
    with tempfile.TemporaryDirectory(prefix="dast-shared-intake-", dir="/tmp") as temporary:
        root = Path(temporary)
        group, gateway, worker = 50000, 50001, 50002
        os.chown(root, 0, group)
        root.chmod(0o2770)
        private = root / "worker-private"
        private.mkdir(mode=0o700)
        os.chown(private, worker, worker)

        env = pin_engine_env(os.environ, PROJ=REPO_ROOT)
        env["PYTHONPATH"] = str(REPO_ROOT / "dast" / "engine")

        def run(uid, action, *arguments):
            result = subprocess.run(
                [sys.executable, "-c", SCRIPT, str(root), action, *arguments],
                user=uid, group=uid, extra_groups=[group], umask=0o007,
                env=env,
                capture_output=True, text=True, check=False,
            )
            assert result.returncode == 0, result.stderr
            return result.stdout

        uploaded = json.loads(run(gateway, "upload"))
        run(worker, "consume")
        run(gateway, "read", uploaded["task"], uploaded["resource"])
        revision = run(worker, "grant", uploaded["task"]).strip()
        run(gateway, "forge", uploaded["task"])
        run(worker, "verify", uploaded["task"])
        run(worker, "revoke", uploaded["task"])
        run(gateway, "forge", uploaded["task"])
        run(worker, "replay", uploaded["task"], revision)
