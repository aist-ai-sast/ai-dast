"""`dast integrator ...` CLI orchestration — thin argument handling over `gateway.integrators`."""

from __future__ import annotations

import sys
from enum import StrEnum

from dastlib.domain.domain_base import comma_values
from dastlib.gateway import integrators as integrators_mod

try:
    import yaml
except Exception:  # pragma: no cover - yaml is a hard dep in practice
    yaml = None


class IntegratorAction(StrEnum):
    """The `dast integrator` subcommands; the parser declares one subparser per member."""

    REGISTER = "register"
    LIST = "list"
    SHOW_POLICY = "show-policy"
    UPDATE = "update"
    ROTATE = "rotate"
    REVOKE = "revoke"


def _load_policy_file(path):
    if yaml is None:
        print("PyYAML is required to load a policy file", file=sys.stderr)
        sys.exit(2)
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except OSError as e:
        print(f"could not read policy file {path!r}: {e}", file=sys.stderr)
        sys.exit(2)
    if not isinstance(data, dict) or "autonomous_policy" not in data:
        print(f"{path!r} must contain a top-level 'autonomous_policy' mapping", file=sys.stderr)
        sys.exit(2)
    return integrators_mod.merge_policy(data["autonomous_policy"])


def _print_policy(policy):
    for key in sorted(policy):
        fields = ", ".join(f"{k}={v}" for k, v in sorted(policy[key].items()))
        print(f"  {key:22} {fields}")


def _register(db_connection, args, *, now):
    policy = _load_policy_file(args.policy)
    errors = integrators_mod.validate_policy(policy)
    if errors:
        print("invalid autonomous_policy:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(2)
    public_id, secret = integrators_mod.register(
        db_connection,
        name=args.name,
        cidrs=comma_values(args.cidr),
        targets=comma_values(args.targets),
        policy=policy,
        expires_at=args.expires_at or None,
        capabilities=getattr(args, "capability", ()),
        now=now,
    )
    print(f"registered integrator '{args.name}'")
    print(f"  public_id: {public_id}")
    print(f"  token:     {public_id}.{secret}")
    print("  (the secret above is shown once — store it in AIST's OrgIntegration(kind=\"dast\") now)")


def _list(db_connection):
    rows = integrators_mod.list_integrators(db_connection)
    if not rows:
        print("no integrators registered")
        return
    # Column widths come from the rows, not from constants: a fixed width is this module's copy of how long
    # an id or a name happens to be, and it overflows silently the moment either grows — on the listing an
    # operator reads to choose which credential to revoke.
    id_width = max(len(str(row["token_public_id"])) for row in rows)
    name_width = max(len(str(row["name"])) for row in rows)
    for row in rows:
        status = "enabled" if row["enabled"] else "REVOKED"
        # Capabilities are printed because `--capability` replaces the whole set rather than adding to
        # it, exactly as `--targets` does. Without a readback the complete set cannot be re-sent.
        print(
            f"  {row['token_public_id']:{id_width}} {row['name']:{name_width}} "
            f"{status:8} targets={row['allowed_targets']} capabilities={row['capabilities']}"
        )


def _show_policy(db_connection, args):
    integrator = integrators_mod.get_by_public_id(db_connection, args.public_id)
    if not integrator:
        print(f"unknown integrator {args.public_id!r}", file=sys.stderr)
        sys.exit(2)
    print(f"{integrator['name']} ({integrator['token_public_id']}):")
    _print_policy(integrator["autonomous_policy"])


def _update(db_connection, args, *, now):
    policy = _load_policy_file(args.policy) if args.policy else None
    try:
        integrators_mod.update(
            db_connection,
            args.public_id,
            cidrs=comma_values(args.cidr) if args.cidr else None,
            targets=comma_values(args.targets) if args.targets is not None else None,
            policy=policy,
            capabilities=[] if getattr(args, "clear_capabilities", False) else getattr(args, "capability", None),
            expires_at=args.expires_at,
            now=now,
        )
    except ValueError as e:
        print(str(e), file=sys.stderr)
        sys.exit(2)
    print(f"updated integrator {args.public_id}")


def _rotate(db_connection, args, *, now):
    try:
        new_public_id, new_secret = integrators_mod.rotate(db_connection, args.public_id, now=now)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        sys.exit(2)
    print(f"rotated {args.public_id} -> {new_public_id}")
    print(f"  token: {new_public_id}.{new_secret}")
    print("  (the old token stops resolving immediately; update AIST's OrgIntegration now)")


def _revoke(db_connection, args, *, now):
    try:
        integrators_mod.revoke(db_connection, args.public_id, now=now)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        sys.exit(2)
    print(f"revoked {args.public_id}")


def cmd_integrator(args, *, history_db, now):
    """One stamp for the whole command, so the row a write leaves carries the moment it was asked for."""
    stamped_at = now()
    db_connection = history_db.connect()
    try:
        action = IntegratorAction(args.iaction)
        if action is IntegratorAction.REGISTER:
            _register(db_connection, args, now=stamped_at)
        elif action is IntegratorAction.LIST:
            _list(db_connection)
        elif action is IntegratorAction.SHOW_POLICY:
            _show_policy(db_connection, args)
        elif action is IntegratorAction.UPDATE:
            _update(db_connection, args, now=stamped_at)
        elif action is IntegratorAction.ROTATE:
            _rotate(db_connection, args, now=stamped_at)
        elif action is IntegratorAction.REVOKE:
            _revoke(db_connection, args, now=stamped_at)
    finally:
        db_connection.close()
