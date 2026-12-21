"""Prove the organisation's OOB channel resolves through the engine and its relay accepts this account.

Run by the deployment as the scan runner, with the engine's location variables. Prints one JSON line
on success and exits non-zero with one sentence naming what is missing otherwise. Reads only: the token
is checked for presence, never printed, and the relay is asked whether the served root is writable.
"""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.environ["DAST_PROJ"], "dast", "engine"))

from dastlib import org_config  # noqa: E402


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


org = org_config.load_org_config(os.environ["DAST_PROJ"])
creds = org.get("creds_path")
server = org_config.oob_server(org)
if not server:
    print(json.dumps({"oob": "not declared"}))
    sys.exit(0)
# A tokenless server is valid (a public one runs none); only a declared reference must resolve.
token_ref = org_config.oob_token_ref(org)
if token_ref and not org_config.oob_token(org, creds):
    fail(f"oob.token_ref names `{token_ref}`, but the credentials store holds no token there")
try:
    transport = org_config.stage_transport(org, creds)
except org_config.StageTransportInvalid as error:
    fail(str(error))
if not transport:
    print(json.dumps({"oob": server, "staging": "not declared"}))
    sys.exit(0)
missing = [field for field in ("host", "user", "key", "root") if not transport.get(field)]
if missing:
    fail(f"the oob.stage_ref entry is missing {', '.join(missing)}")
key = os.path.expanduser(transport["key"])
if not os.access(key, os.R_OK):
    fail(f"the staging key {key} named by oob.stage_ref is not readable by this account")
# The options the engine's own staging calls use, so a pass here means a pass at run time.
probe = subprocess.run(
    ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new",
     "-i", key, f"{transport['user']}@{transport['host']}",
     f"test -d {transport['root']} && test -w {transport['root']}"],
    capture_output=True, text=True, timeout=60, check=False,
)
if probe.returncode:
    detail = (probe.stderr.strip().splitlines() or [f"exit {probe.returncode}"])[-1]
    fail(
        f"the relay {transport['host']} does not let {transport['user']} write {transport['root']} with {key} "
        f"({detail}); authorize {key}.pub through oob_relay_stage_authorized_keys in the relay's deployment, "
        f"which installs it for the relay's SSH user — the entry's `user` must be that same account"
    )
print(json.dumps({"oob": server, "staging": transport["host"], "root": transport["root"]}))
