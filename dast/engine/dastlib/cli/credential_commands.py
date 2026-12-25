"""Trusted host credential writes; secret values travel over stdin, never argv or stdout."""

import json
import sys

from pydantic import ValidationError

from dastlib.credentials_store import CredentialChanges, CredentialConflict, CredentialsUnavailable, apply_credentials


def configure_credentials(parser):
    parser.add_argument("action", choices=["apply"], help="merge updates/expected JSON from private stdin")


def run_credentials(args, runtime):
    try:
        changes = CredentialChanges.model_validate_json(sys.stdin.read())
        changed = apply_credentials(runtime.settings.org.get("creds_path"), changes)
    except ValidationError:
        print(json.dumps({"error": "invalid_credential_input"}), file=sys.stderr)
        return 2
    except CredentialConflict:
        print(json.dumps({"error": "credential_conflict"}), file=sys.stderr)
        return 3
    except CredentialsUnavailable as unavailable:
        print(json.dumps({"error": "credential_store_unavailable", "detail": str(unavailable)}), file=sys.stderr)
        return 4
    print(json.dumps({"changed": changed}))
    return 0
