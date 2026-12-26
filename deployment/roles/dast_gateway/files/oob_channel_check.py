"""Prove the organisation's OOB channel resolves through the engine and its relay accepts this account.

Run by the deployment as the scan runner, with the engine's location variables. Prints one JSON line
on success and exits non-zero with one sentence naming what is missing otherwise. Reads only: the token
is checked for presence, never printed, and the relay is asked whether the served root is writable.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.environ["DAST_PROJ"], "dast", "engine"))

from dastlib import oob, org_config  # noqa: E402


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


org = org_config.load_org_config(os.environ["DAST_PROJ"])
server = org_config.oob_server(org)
if not server:
    print(json.dumps({"oob": "not declared"}))
    sys.exit(0)
# A tokenless server is valid (a public one runs none); only a declared reference must resolve.
try:
    org_config.oob_token(org)
except org_config.CredentialsUnavailable as error:
    fail(f"oob.token_ref: {error}")
try:
    transport = org_config.stage_transport(org)
except org_config.StageTransportInvalid as error:
    fail(str(error))
if transport is None:
    print(json.dumps({"oob": server, "staging": "not declared"}))
    sys.exit(0)
try:
    oob.verify_staging(oob.relay_for(transport))
except oob.OobError as error:
    fail(
        f"{error}. If the relay refused the login, authorize {transport.key}.pub through "
        f"oob_relay_stage_authorized_keys in the relay's deployment, which installs it for the relay's SSH user — "
        f"the entry's `user` must be that same account"
    )
print(json.dumps({"oob": server, "staging": transport.host, "root": transport.root}))
