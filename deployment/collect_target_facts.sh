#!/usr/bin/env bash
# Report, as JSON on stdout, what the DAST gateway deployment needs to know about a target host.
#
# Run over SSH by `deployment/deploy init-config --probe` so the interactive config helper can
# offer real interfaces and addresses instead of asking the operator to recall them, and can
# refuse to author a config for a host that cannot run the stack. Read-only: it inspects and
# prints, and changes nothing.
#
# Every probe degrades to a null/empty value rather than failing the whole collection: a missing
# `aws` binary is a fact worth reporting, not a reason to abort config authoring.
set -uo pipefail

json_string() {
    printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' 2>/dev/null || printf '""'
}

json_bool_or_null() {
    case "$1" in
        true|false) printf '%s' "$1" ;;
        *) printf 'null' ;;
    esac
}

collect_interfaces_json() {
    # `ip -j` is the only stable machine-readable form; without it, report nothing rather than
    # parsing human output that differs between iproute2 releases.
    if ! command -v ip >/dev/null 2>&1; then
        printf '{"interfaces": [], "addresses_by_interface": {}}'
        return
    fi
    ip -j addr show 2>/dev/null | python3 -c '
import json, sys

try:
    links = json.load(sys.stdin)
except (json.JSONDecodeError, ValueError):
    links = []

interfaces = []
addresses = {}
for link in links if isinstance(links, list) else []:
    name = link.get("ifname")
    if not name:
        continue
    interfaces.append(name)
    addresses[name] = [
        entry["local"]
        for entry in link.get("addr_info") or []
        if entry.get("local") and entry.get("scope") != "link"
    ]
print(json.dumps({"interfaces": interfaces, "addresses_by_interface": addresses}))
' 2>/dev/null || printf '{"interfaces": [], "addresses_by_interface": {}}'
}

collect_aws_profiles_json() {
    if ! command -v aws >/dev/null 2>&1; then
        printf '{}'
        return
    fi
    local profiles
    profiles="$(aws configure list-profiles 2>/dev/null)" || profiles=""
    if [ -z "${profiles}" ]; then
        printf '{}'
        return
    fi
    {
        printf '{'
        local first=1
        while IFS= read -r profile; do
            [ -n "${profile}" ] || continue
            local state="expired"
            if aws sts get-caller-identity --profile "${profile}" >/dev/null 2>&1; then
                state="valid"
            fi
            [ "${first}" -eq 1 ] || printf ','
            first=0
            printf '%s: %s' "$(json_string "${profile}")" "$(json_string "${state}")"
        done <<<"${profiles}"
        printf '}'
    }
}

docker_version="$(docker version --format '{{.Server.Version}}' 2>/dev/null || printf '')"
compose_version="$(docker compose version --short 2>/dev/null || printf '')"

claude_authenticated=null
if command -v claude >/dev/null 2>&1; then
    if [ -s "${HOME}/.claude/.credentials.json" ] || [ -n "${ANTHROPIC_API_KEY:-}" ]; then
        claude_authenticated=true
    else
        claude_authenticated=false
    fi
fi

port_443_free=null
if command -v ss >/dev/null 2>&1; then
    if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE '(^|:)443$'; then
        port_443_free=false
    else
        port_443_free=true
    fi
fi

legacy_service=null
if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet dast-gateway.service 2>/dev/null; then
        legacy_service=true
    else
        legacy_service=false
    fi
fi

network_json="$(collect_interfaces_json)"
aws_json="$(collect_aws_profiles_json)"

python3 - "${network_json}" "${aws_json}" \
    "${docker_version}" "${compose_version}" \
    "$(json_bool_or_null "${claude_authenticated}")" \
    "$(json_bool_or_null "${port_443_free}")" \
    "$(json_bool_or_null "${legacy_service}")" <<'PY'
import json, sys

network = json.loads(sys.argv[1])
facts = {
    "interfaces": network.get("interfaces", []),
    "addresses_by_interface": network.get("addresses_by_interface", {}),
    "aws_profiles": json.loads(sys.argv[2]),
    "docker_version": sys.argv[3],
    "compose_version": sys.argv[4],
    "claude_authenticated": json.loads(sys.argv[5]),
    "port_443_free": json.loads(sys.argv[6]),
    "legacy_gateway_service_active": json.loads(sys.argv[7]),
}
print(json.dumps(facts, indent=2, sort_keys=True))
PY
