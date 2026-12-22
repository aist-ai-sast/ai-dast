"""What resolving a layout wrongly costs, asserted through the operations that pay the cost.

`layout.py` decides where the engine reads and writes. Getting it wrong has three consequences, and these
are the cases: a run's state lands where the next command does not look for it; a target spec cannot be
validated, so the run cannot resolve what it is testing; and an organisation's own spec shape stops
governing. Each case performs the operation and asserts its observable result, rather than comparing a
resolved path against a re-derivation of the resolver.
"""

import importlib.util
import json
import os
import sqlite3
from pathlib import Path

import yaml
from dastlib import current_run
from dastlib.cli.composition import open_database
from dastlib.layout import resolve_project_layout
from dastlib.registry.targets import list_target_names, load_target_spec, validate_target_spec
from dastlib.scenarios.registry import (
    launch_requirements_for,
    resolve_spec_model,
    scenario_type_for,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_separate_instance_uses_its_own_catalog_and_runtime_with_engine_sql(tmp_path):
    instance = tmp_path / "instance"
    layout = resolve_project_layout({"DAST_PROJ": str(REPO_ROOT), "DAST_INSTANCE_ROOT": str(instance)})
    assert list_target_names(layout.target_specs_dir) == []
    assert Path(layout.target_specs_dir).is_relative_to(instance)
    Path(layout.history_dir).mkdir(parents=True)
    with open_database(layout) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='integrators'").fetchone()
    assert Path(layout.database_path).is_relative_to(instance)
    assert Path(layout.reports_dir).is_relative_to(instance)
    assert Path(layout.report_templates_dir).is_relative_to(REPO_ROOT)


def test_source_projection_and_blackbox_boundary_use_the_same_instance_tree(tmp_path):
    from dastlib.registry.target_spec import TargetSpec
    from dastlib.scenarios.registry import resolve
    from dastlib.workflow.agent_input_context import _Projection, _readable_source_checkouts

    engine = tmp_path / "engine"
    instance = tmp_path / "instance"
    layout = resolve_project_layout({"DAST_PROJ": str(engine), "DAST_INSTANCE_ROOT": str(instance)})
    clone = instance / "source-target" / "app"
    (clone / ".git").mkdir(parents=True)
    (engine / "source-target" / "app" / ".git").mkdir(parents=True)
    spec = TargetSpec.from_mapping({"name": "app", "sources": [{"repo": "app"}]})
    projection = _Projection(
        runs_dir=layout.runs_dir, run_id="probe", project_root=layout.project_root,
        instance_root=layout.instance_root, reports_dir=layout.reports_dir,
        boundary=(), target_spec=spec,
    )
    assert _readable_source_checkouts(projection, job_id="source-check") == {"app": str(clone)}
    for scenario in ("blackbox", "network"):
        projection.boundary = resolve(scenario).read_boundary(layout)
        assert _readable_source_checkouts(projection, job_id="source-check") == {"app": ""}
        projection.instance_root = layout.project_root
        assert _readable_source_checkouts(projection, job_id="source-check") == {"app": ""}
        projection.instance_root = layout.instance_root

#: A source-driven product with the parts this case is about: two tiers naming AWS profiles, declared
#: authentication, and sources pinned from a version endpoint. Invented here, because a case about
#: where the schema is resolved from must not also depend on what a live target currently declares.
_PORTABLE_SPEC = """\
name: portable
description: Synthetic source-driven API whose spec exercises the portable schema path.
component_type: api-backend
product_family: portable
environments:
  default_tier: test
  test: {aws_profile: portable-test, stands: [qa, qa2], addresses: {api: "https://{stand}.example.test"}, rules: full}
  prod: {aws_profile: portable-prod, addresses: {api: "https://live.example.test"}, rules: controlled-write}
auth:
  methods:
    - {id: password-grant, type: oauth2-password, token_url: "https://{host}/oauth2/token", client_id: "3rdParty",
       asset: api}
  accounts:
    - {ref: primary, privilege: high, tier: test, role: "account owner"}
    - {ref: secondary, privilege: low, tier: test, role: "second tenant for cross-tenant checks"}
sources:
  - {repo: portable_service, path: service, role: "the request handlers under test"}
source_pin:
  - method: version-endpoint
    endpoint: "GET /maintenance/version"
    parse: "`revision` is the deployed build's short git SHA"
    repo: portable_service
    asset: api
schema_urls: {}
assets:
  - id: api
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""


def _resolves_every_skill(_skill):
    """A resolver that answers "yes, a check" for any name — these cases are about other spec rules.

    Passed explicitly because the validator requires it: a resolver that could be omitted would
    disable the check-reference rule for every caller that forgot it.
    """
    return "/checks/any.md"


def _every_check_names_a_host(_skill):
    """A placement resolver that says every check binds a host, so each row belongs on an asset.

    Passed explicitly for the same reason as `_resolves_every_skill`: the validator takes no default.
    """
    return True


def test_external_catalog_is_isolated_and_updates_without_a_process_restart(tmp_path):
    project = tmp_path / "engine"
    bundled = project / "dast" / "targets" / "bundled"
    bundled.mkdir(parents=True)
    (bundled / "target.yaml").write_text(_PORTABLE_SPEC)
    catalog = tmp_path / "instance" / "active"
    catalog.mkdir(parents=True)
    layout = resolve_project_layout({"DAST_PROJ": str(project), "DAST_TARGETS_ROOT": str(catalog)})
    assert list_target_names(layout.target_specs_dir) == []
    assert load_target_spec(layout.target_specs_dir, "bundled") is None

    for revision, description in (("one", "First approved target"), ("two", "New approved target")):
        bundle = tmp_path / "instance" / "revisions" / "portable" / revision
        bundle.mkdir(parents=True)
        payload = yaml.safe_load(_PORTABLE_SPEC)
        payload["description"] = description
        spec_file = bundle / "target.yaml"
        spec_file.write_text(yaml.safe_dump(payload))
        # Equal timestamps are common when bundles are copied from archives.
        os.utime(spec_file, ns=(1_000_000_000, 1_000_000_000))
        pending = catalog / ".pending"
        pending.symlink_to(bundle, target_is_directory=True)
        pending.replace(catalog / "portable")
        assert list_target_names(layout.target_specs_dir) == ["portable"]
        assert load_target_spec(layout.target_specs_dir, "portable").description == description


def _module_file(module_name: str) -> Path:
    spec = importlib.util.find_spec(module_name)
    assert spec is not None and spec.origin is not None
    return Path(spec.origin)


# Each live declaration is exercised at its actual package depth. This is explicit on purpose: discovering
# declarations by scanning source text would test one spelling in the implementation, not layout behaviour.
# The two hooks are what remains: they are entry points with no caller to be handed a resolved layout, which
# is what makes a self-resolving declaration correct for them and for nothing else. `findings.agent_ingest`
# left this list when `ENG-8` gave it the layout as an argument — both its callers had resolved one already,
# and the module-scope resolution served whichever environment imported the engine first to every later load.
SELF_RESOLVING_MODULES = tuple(
    _module_file(module_name) for module_name in ("activity_logger", "activity_logger_subagent")
)


def test_both_hooks_import_cleanly_at_the_paths_they_declare():
    """A hook that cannot import is a hook that logs nothing, and it says so nowhere.

    Both swallow every exception and exit 0 by design — a broken hook must not break the tool call it
    observes — so a moved module or a renamed helper produces no local signal at all. What a reader sees
    instead is a run whose commands never reach `activity.jsonl`, and then an audit that downgrades every
    verdict resting on them to `UNVERIFIED`. Importing them is what turns that into a failure here.
    """
    for module_name in ("activity_logger", "activity_logger_subagent"):
        module = importlib.import_module(module_name)
        assert callable(module.main), f"{module_name} has no callable main() for the hook to invoke"


def test_a_runs_state_lands_where_the_next_command_reads_it_and_a_legacy_store_is_untouched(tmp_path: Path):
    """The armed-run pointer and the database go to the canonical store, and a legacy tree is left alone.

    A host in service before the runtime tree moved still carries `history/`. If resolution consults the
    filesystem, the pointer and the database land there — and every later command resolving the canonical
    location reads an empty store, so a run's own evidence is invisible to the audit that has to support
    its verdicts. The decoys here are what a resolver that probes would pick.
    """
    project_root = tmp_path / "repo"
    legacy = project_root / "history"
    legacy.mkdir(parents=True)
    (legacy / "history.db").write_bytes(b"decoy")
    (legacy / ".current-run").write_text("decoy-run", encoding="utf-8")

    # Resolution happens while the canonical tree is still absent and the legacy one exists — the only
    # tree where a probing resolver and this one disagree. Creating the directory afterwards is what any
    # writer does; doing it first would make both resolvers agree and the case would measure nothing.
    layout = resolve_project_layout({"DAST_PROJ": str(project_root)})
    Path(layout.history_dir).mkdir(parents=True, exist_ok=True)

    current_run.write(layout.history_dir, "2026-08-03_local_deep_camstack")
    with sqlite3.connect(layout.database_path) as connection:
        connection.execute("CREATE TABLE probe (id INTEGER PRIMARY KEY)")

    # Read back through a fresh resolution, which is what the next command performs.
    reread = resolve_project_layout({"DAST_PROJ": str(project_root)})
    assert current_run.read(reread.history_dir) == "2026-08-03_local_deep_camstack"
    with sqlite3.connect(reread.database_path) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='probe'").fetchone()

    # Nothing was written to the store nobody reads.
    assert (legacy / "history.db").read_bytes() == b"decoy"
    assert (legacy / ".current-run").read_text(encoding="utf-8") == "decoy-run"


def test_a_source_driven_spec_validates_on_a_tree_that_carries_no_schema_of_its_own(tmp_path: Path):
    """A portable deployment validates through its scenario model without a supplemental schema.

    The spec is declared here rather than read out of `dast/targets/`: loaded from the registry, an
    edit to a live target — a tier renamed, a profile added — turns this case red or green with no
    change to the code it is about, and the case stops being about the layout at all.
    """
    spec_payload = yaml.safe_load(_PORTABLE_SPEC)
    declared_aws_profiles = ("portable-test", "portable-prod")
    portable_root = tmp_path / "clone"
    (portable_root / "dast" / "targets" / "portable").mkdir(parents=True)
    assert not (portable_root / "dast" / "schema").exists()

    assert SELF_RESOLVING_MODULES, "no live module depth was supplied to the layout operation"
    for module in SELF_RESOLVING_MODULES:
        layout = resolve_project_layout({"DAST_PROJ": str(portable_root)}, module_file=str(module))
        problems = validate_target_spec(
            spec_payload,
            schema_path=layout.target_schema_path,
            resolve_scenario_type=scenario_type_for,
            resolve_spec_model=resolve_spec_model,
            resolve_launch_requirements=launch_requirements_for,
            resolve_check_skill=_resolves_every_skill,
            check_names_host=_every_check_names_a_host,
            declared_aws_profiles=declared_aws_profiles,
        )
        assert problems == [], f"the source-driven model rejected a shipped spec from {module}: {problems}"


def test_an_organisations_own_schema_accepts_and_rejects_by_its_extra_policy(tmp_path: Path):
    """A project root carrying its own schema has its rules applied, not the engine's.

    The other half of the same fallback, and why it is a pair rather than one path: an organisation may
    tighten the shape its target specs must meet. Drop the project-root candidate and that tightening
    silently stops being enforced, so specs it should reject start validating. Asserted with a schema that
    rejects what the engine's own accepts.
    """
    project_root = tmp_path / "repo"
    own_schema_dir = project_root / "dast" / "schema"
    own_schema_dir.mkdir(parents=True)
    (own_schema_dir / "target.schema.json").write_text(
        json.dumps(
            {
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object",
                "properties": {"description": {"type": "string", "minLength": 20}},
            }
        ),
        encoding="utf-8",
    )

    layout = resolve_project_layout({"DAST_PROJ": str(project_root)})

    payload = {
        "name": "portable",
        "description": "short",
        "component_type": "api-backend",
        "product_family": "cloud",
        "environments": {"default_tier": "test", "test": {"addresses": {"api": "https://portable.example.test"}}},
        "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
    }
    problems = validate_target_spec(
        payload,
        schema_path=layout.target_schema_path,
        resolve_scenario_type=scenario_type_for,
        resolve_spec_model=resolve_spec_model,
        resolve_launch_requirements=launch_requirements_for,
        resolve_check_skill=_resolves_every_skill,
        check_names_host=_every_check_names_a_host,
    )
    assert problems, "the organisation's own schema was not applied, so its extra requirement is unenforced"
    assert any("description" in problem for problem in problems), problems

    payload["description"] = "catalog backend owned by the cloud security team"
    assert validate_target_spec(
        payload,
        schema_path=layout.target_schema_path,
        resolve_scenario_type=scenario_type_for,
        resolve_spec_model=resolve_spec_model,
        resolve_launch_requirements=launch_requirements_for,
        resolve_check_skill=_resolves_every_skill,
        check_names_host=_every_check_names_a_host,
    ) == []


def test_an_invalid_organisation_schema_refuses_validation_with_an_operator_facing_problem(tmp_path: Path):
    schema = tmp_path / "target.schema.json"
    schema.write_text(json.dumps({"type": "not-a-json-schema-type"}), encoding="utf-8")
    payload = {
        "name": "portable",
        "description": "catalog backend",
        "component_type": "api-backend",
        "product_family": "cloud",
        "environments": {"default_tier": "test", "test": {"addresses": {"api": "https://portable.example.test"}}},
        "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
    }

    problems = validate_target_spec(
        payload,
        schema_path=str(schema),
        resolve_scenario_type=scenario_type_for,
        resolve_spec_model=resolve_spec_model,
        resolve_launch_requirements=launch_requirements_for,
        resolve_check_skill=_resolves_every_skill,
        check_names_host=_every_check_names_a_host,
    )

    assert any("organisation schema file is invalid" in problem for problem in problems)


def test_a_relative_project_root_still_resolves_addresses_another_process_can_use(tmp_path: Path):
    """Paths this resolver composes are read by other processes with other working directories.

    A confined session resolves its read boundary — `target_sources_dir` — against its own cwd, so a
    relative address names one directory for the process that composed it and another for the one that
    applies it, and the boundary is applied to neither. "Absolute" is the property a second process
    needs, so that is what is asserted, over the addresses this resolver composes from the root itself.
    """
    tree = tmp_path / "project"
    (tree / "dast" / "targets").mkdir(parents=True)
    entered_from = os.getcwd()
    try:
        os.chdir(tree)
        layout = resolve_project_layout({"DAST_PROJ": "."})
    finally:
        os.chdir(entered_from)

    for name in ("project_root", "target_sources_dir", "target_specs_dir", "runs_dir",
                 "database_path", "reports_dir", "operator_workspace_dir"):
        value = getattr(layout, name)
        assert os.path.isabs(value), f"{name} is {value!r}, which another process resolves elsewhere"
    assert Path(layout.target_sources_dir) == tree / "source-target"
