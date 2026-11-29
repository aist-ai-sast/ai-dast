"""Independent login against the real application, using only saved account credentials."""

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class Account:
    username: str
    password: str


def main():
    records = json.loads(Path("/run/secrets/credentials.json").read_text())
    record = records[sys.argv[1]]
    account = Account(username=record.get("username") or record["email"], password=record["password"])
    base = "http://application:8080/realms/onboarding/protocol/openid-connect"
    request = Request(base + "/token", data=urlencode({
        "grant_type": "password", "client_id": "onboarding-client", "scope": "openid email profile",
        "username": account.username, "password": account.password,
    }).encode())
    with urlopen(request, timeout=30) as response:
        token = json.load(response)["access_token"]
    with urlopen(Request(base + "/userinfo", headers={"Authorization": f"Bearer {token}"}), timeout=30) as response:
        identity = json.load(response)
    assert identity["email_verified"] is True
    assert identity["email"] == account.username
    Path("/output/identity.json").write_text(json.dumps({
        "subject": identity["sub"], "email_verified": identity["email_verified"], "email": identity["email"],
    }))


if __name__ == "__main__":
    main()
