# Triage TLS material

`Caddyfile` defines the TLS edge. The `dast_triage` role owns deployment and the
certificate-authority lifecycle. It adopts an existing authority and requires an
explicit opt-in before initializing a new one.

## Deployed layout

Under the default `/opt/dast-triage` installation root:

- `deployment/docker-compose.yml` — rendered from the shared compose template
- `deployment/step-ca-data/` — persistent certificate-authority state
- `deployment/ca-password` — CA password mounted as a compose secret
- `current/` — application tree

Configure installation and CA paths through the role when different locations are
required. Preserve existing CA state during migration; replacing it invalidates
trust in certificates issued by that authority.

## Operating it

    docker compose -f /opt/dast-triage/deployment/docker-compose.yml --profile triage ps
    docker compose -f /opt/dast-triage/deployment/docker-compose.yml --profile triage logs -f triage
    docker compose -f /opt/dast-triage/deployment/docker-compose.yml --profile triage restart

`--profile triage` selects the services in the shared compose template. An invocation
without a profile selects nothing.

## The root certificate

The CA state contains `certs/root_ca.crt`. The role installs this certificate into
the host trust store. Import the same root into workstation browsers that access
the board.
