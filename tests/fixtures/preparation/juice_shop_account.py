"""A researched recipe for the isolated Juice Shop acceptance target, not a product adapter."""

import argparse
import json
import secrets
import urllib.error
import urllib.request
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=("register", "prepare", "reuse", "cleanup"))
parser.add_argument("endpoint")
parser.add_argument("credential_ref", nargs="?")
parser.add_argument("--expected-products", type=int, default=1)
parser.add_argument("--fixture")
arguments = parser.parse_args()


def request(path, *, payload=None, token="", method=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers.update(Authorization=f"Bearer {token}", Cookie=f"token={token}")
    command = urllib.request.Request(
        arguments.endpoint + path, headers=headers,
        data=json.dumps(payload).encode() if payload is not None else None,
        method=method,
    )
    with urllib.request.urlopen(command, timeout=15) as response:
        return json.load(response)


if arguments.mode == "register":
    account = {"email": f"acceptance-{secrets.token_hex(10)}@onboarding.invalid", "password": secrets.token_urlsafe(32)}
    # Retain recovery access before issuing the external write; the engine imports it after completion.
    Path("/output/credentials.json").write_text(json.dumps({arguments.credential_ref or "member": account}))
    request("/api/Users", payload={**account, "passwordRepeat": account["password"]})
else:
    account = json.loads(Path("/run/secrets/credentials.json").read_text())[arguments.credential_ref]

anonymous = request("/rest/user/whoami")["user"]
assert not anonymous.get("id"), "A successful anonymous response must not count as an authenticated identity"
try:
    request("/rest/user/login", payload={"email": account["email"], "password": "incorrect-acceptance-password"})
except urllib.error.HTTPError as error:
    assert error.code == 401
else:
    raise AssertionError("The negative login control unexpectedly authenticated")

login = request("/rest/user/login", payload=account)["authentication"]
token, basket_id = login["token"], login["bid"]
identity = request("/rest/user/whoami?fields=id,email,role", token=token)["user"]
assert identity["email"] == account["email"] and identity["role"] == "customer"
if arguments.mode in {"register", "prepare"} and arguments.expected_products:
    assert not request(f"/rest/basket/{basket_id}", token=token)["data"]["Products"]
    product = request("/api/Products")["data"][0]
    request("/api/BasketItems", token=token, payload={"BasketId": basket_id, "ProductId": product["id"], "quantity": 1})
if arguments.mode == "cleanup":
    fixture = json.loads(Path(arguments.fixture).read_text())
    assert fixture["identity"] == identity and fixture["basket_id"] == basket_id
    current = request(f"/rest/basket/{basket_id}", token=token)["data"]
    assert current["UserId"] == identity["id"]
    for product in current["Products"]:
        item = product["BasketItem"]
        if item["id"] in fixture["items"]:
            assert item["BasketId"] == basket_id
            request(f"/api/BasketItems/{item['id']}", token=token, method="DELETE")
basket = request(f"/rest/basket/{basket_id}", token=token)["data"]
assert basket["UserId"] == identity["id"]
assert len(basket["Products"]) == arguments.expected_products
Path("/output/identity.json").write_text(json.dumps({
    "identity": identity, "basket_id": basket_id, "products": [item["id"] for item in basket["Products"]],
    "items": [item["BasketItem"]["id"] for item in basket["Products"]],
    "anonymous_identity_absent": True, "incorrect_password_refused": True,
}))
print("Verified login, customer role, basket ownership and expected contents")
