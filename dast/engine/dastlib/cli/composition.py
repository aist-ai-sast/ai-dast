"""Composition root for CLI dependencies and settings."""

from __future__ import annotations

import glob
import os
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from dastlib import observability, org_config as org_config_mod, settings as settings_mod
from dastlib.gateway import admission as admission_mod
from dastlib.kernel import now_utc_z
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_bundles import TARGET_FILE_ERRORS
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.shared_files import share_file
from dastlib.store import db_schema as db_schema_mod, history_store as history_store_mod
from dastlib.workflow import launch_authority

#: Provider-wide cap on simultaneously in-flight v2 runs. SQLite history, git mirrors and the AWS SSO
#: session are shared engine-wide, so this can be raised but never removed; the provider stays
#: fail-closed (409 CAPACITY_BUSY) regardless.
DEFAULT_MAX_CONCURRENT_RUNS = 1


def max_concurrent_runs(env) -> int:
    """The run cap this process enforces, from the environment, never below one."""
    try:
        return max(1, int(env.get("DAST_MAX_CONCURRENT_RUNS") or DEFAULT_MAX_CONCURRENT_RUNS))
    except ValueError:
        return DEFAULT_MAX_CONCURRENT_RUNS


def open_database(layout) -> sqlite3.Connection:
    """Open the history database and bring its schema up to date.

    The schema is applied on every open rather than at `init` alone, because four processes share this
    store and any of them can be the first to reach a database a migration has not been applied to.
    """
    connection = sqlite3.connect(layout.database_path)
    try:
        share_file(layout.database_path)
        db_schema_mod.apply_schema(connection, project_root=layout.project_root)
    except BaseException:
        connection.close()
        raise
    return connection


def skills_dir(layout) -> str:
    """Where the agent contracts a target's `skill:` refs name live."""
    from dastlib.workflow import check_namespace

    return check_namespace.commands_dir(layout.project_root)


def check_skill_resolver(layout):
    """Answers "is this name a check, and where does it live" — the planner's and packet builder's own
    question, handed to spec validation so all three agree.

    Distinct from `read_skill_index` below, which answers "where does a skill of ANY kind named X
    live". A spec validated against that wider index certifies a row naming a reference skill, which
    no `/checks:<name>` invocation can reach.
    """
    from dastlib.workflow import check_namespace

    return lambda skill: check_namespace.check_skill_path(layout.project_root, skill)


def check_host_resolver(layout):
    """Answers "is this check bound to a host" from the check's own `arguments:`; None for a non-check,
    which `resolve_check_skill` already reports. A check whose file or front matter cannot be read raises
    `CheckUnreadable`, which the placement rule reports against the row that names it."""
    from dastlib.registry.spec_models import CheckUnreadable
    from dastlib.workflow import check_namespace, skill_arguments

    def names_host(skill):
        path = check_namespace.check_skill_path(layout.project_root, skill)
        if not path:
            return None
        try:
            with open(path, encoding="utf-8") as handle:
                return skill_arguments.names_host(handle.read())
        except (OSError, UnicodeDecodeError, skill_arguments.SkillArgumentError) as error:
            raise CheckUnreadable(f"{path}: {error}") from error

    return names_host


def read_skill_index(layout):
    """basename (no .md) -> path for every contract under the skills directory, recursive — plus the
    sorted list of any basename that collides across two or more paths.

    `target.yaml` `skill:` refs are bare names, so this is what resolves one regardless of which
    subfolder it lives in. The collision list is what keeps an ambiguous bare name from resolving to
    whichever file the walk reached first.
    """
    paths_by_basename = {}
    duplicate_basenames = set()
    for path in glob.glob(os.path.join(skills_dir(layout), "**", "*.md"), recursive=True):
        name = os.path.basename(path)[:-3]
        if name in paths_by_basename:
            duplicate_basenames.add(name)
        else:
            paths_by_basename[name] = path
    return paths_by_basename, sorted(duplicate_basenames)


def load_target_spec(settings, name):
    """A target's spec, with the target's own `repos:` map merged into the resolver.

    A target's map is authoritative over the organisation defaults, so repo locations live in
    `target.yaml` rather than in engine code.
    """
    return _with_spec_repos(settings, targets_mod.load_target_spec(settings.layout.target_specs_dir, name))


def _with_spec_repos(settings, spec):
    if spec is not None:
        for repo_name, repo_directory in (getattr(spec, "repos", None) or {}).items():
            if repo_name and repo_directory:
                settings.repos[str(repo_name)] = str(repo_directory)
    return spec


@dataclass(frozen=True)
class EngineRuntime:
    """Everything a command handler is allowed to take from outside itself."""

    settings: settings_mod.EngineSettings
    open_connection: Callable
    now: Callable
    load_spec: Callable
    skill_index: Callable
    #: One name -> its check file, or "". The planner, the packet builder and spec validation all
    #: ask this, so a row that validates is a row a job can be built for.
    check_skill: Callable
    max_concurrent_runs: int = DEFAULT_MAX_CONCURRENT_RUNS
    #: Installation root used by selftest; independent from the scanned project root.
    engine_dir: str = field(default="")

    def for_run(self, run_id):
        """Bind target reads to this run's admitted revision without changing the shared runtime."""
        if not run_id:
            return self
        settings = replace(self.settings, repos=dict(self.settings.repos))

        def load(name):
            return _with_spec_repos(settings, launch_authority.load_spec_for_run(
                self.layout.runs_dir, run_id, name,
                load_spec=self.load_spec, database_path=self.layout.database_path,
            ))

        return replace(self, settings=settings, load_spec=load)

    @property
    def layout(self):
        """Where every store is, for this process."""
        return self.settings.layout

    @property
    def skills_dir(self) -> str:
        """Where the agent contracts a target's `skill:` refs name live."""
        return skills_dir(self.layout)

    @property
    def declared_aws_profiles(self) -> tuple:
        """The AWS profile names this organisation declares — what a spec's `aws_profile` is checked against.

        A block that cannot be read is a configuration error, and it is raised as one rather than
        answered with an empty tuple: empty means "this organisation uses no AWS", under which every
        spec naming a profile becomes invalid and the login gate's branch disappears — so a typo would
        surface as ten broken targets instead of as the one line that is wrong.
        """
        return tuple(org_config_mod.aws_profiles(self.settings.org))

    def load_valid_spec(self, name):
        """The run path's loader: refuse a spec that does not satisfy the one definition of valid.

        Validates the spec it is about to RETURN, not the file on disk: those are not always the same
        object (the loader is memoized, merges the repo map, and is substitutable), and checking one
        while handing back the other is a seam an invalid spec can walk through.

        A method rather than a second field, so it reads `self.load_spec` and a substituted loader is
        what gets validated. Two independently substitutable loaders would let a caller replace one and
        silently keep the other, which is how a run gets admitted against a spec nobody meant.
        """
        spec = self.load_spec(name)
        if spec is None:
            raise targets_mod.TargetSpecInvalid(name, ["no target.yaml found"])
        # An unreadable AWS-profile block reaches every caller of this loader as the same refusal a bad
        # spec does, so the run path reports it rather than stopping on a traceback.
        try:
            problems = self.validate_spec_payload(spec.to_dict())
        except org_config_mod.AwsProfilesInvalid as error:
            raise targets_mod.TargetSpecInvalid(name, [str(error)]) from error
        if problems:
            raise targets_mod.TargetSpecInvalid(name, problems)
        return spec

    def validate_spec_payload(self, payload):
        """Apply the run loader's instance and skill policy to unpublished target data as well."""
        _skill_paths, duplicate_skills = self.skill_index()
        return targets_mod.validate_target_spec(
            payload,
            schema_path=self.layout.target_schema_path,
            resolve_scenario_type=scenarios_registry_mod.scenario_type_for,
            resolve_spec_model=scenarios_registry_mod.resolve_spec_model,
            resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
            resolve_check_skill=self.check_skill,
            check_names_host=check_host_resolver(self.layout),
            duplicate_skill_names=tuple(duplicate_skills),
            declared_aws_profiles=self.declared_aws_profiles,
        )

    def target_file_problems(self, names) -> dict[str, list[str]]:
        """Each named target's `target.yaml` as published, judged by `validate_spec_payload`: its problems, in
        the order given, empty when it is valid.

        The one reader `dast targets validate` and the gateway's startup check share. A file that cannot be
        read or parsed is a problem of that target, never an exception. An unreadable AWS-profile block is the
        organisation's, not any target's, so it raises `AwsProfilesInvalid` before any file is read, also
        when there is no target at all.
        """
        self.declared_aws_profiles  # noqa: B018 — read for its refusal alone
        problems = {}
        for name in names:
            target_file = targets_mod.target_file_path(self.layout.target_specs_dir, name)
            try:
                payload = targets_mod.read_target_payload(target_file)
            except TARGET_FILE_ERRORS as error:
                problems[name] = [f"cannot read {target_file}: {error}"]
                continue
            problems[name] = self.validate_spec_payload(payload)
        return problems

    def unfit_checks(self, project_root) -> str:
        """Why this instance could not work from the checks of another project root; blank when it could.

        A target that is invalid already says nothing about the checks, so only one they would break counts.
        """
        from dastlib.workflow import skill_arguments

        layout = replace(self.layout, project_root=project_root)
        candidate = replace(self, settings=replace(self.settings, layout=layout),
                            skill_index=lambda: read_skill_index(layout), check_skill=check_skill_resolver(layout))
        names = targets_mod.list_target_names(self.layout.target_specs_dir)
        now, then = self.target_file_problems(names), candidate.target_file_problems(names)
        unusable = [f"{check} {reason}" for check, reason in skill_arguments.unusable_checks(project_root).items()]
        broken = [f"target {name}: {then[name][0]}" for name in names if then[name] and not now[name]]
        return "; ".join(unusable + broken)

    def history_db(self) -> history_store_mod.HistoryDatabase:
        """The history database as one value: where it is, and how to open it.

        Built per call from `open_connection`, so a substituted opener is what the layer below opens.
        """
        return history_store_mod.HistoryDatabase(self.layout.database_path, self.open_connection)

    def admission_runtime(self) -> admission_mod.AdmissionRuntime:
        """What the admission service is handed: the locations, the database, the clock, the two spec
        loaders and the run cap, mapped onto the record that service declares."""
        return admission_mod.AdmissionRuntime(
            layout=self.layout,
            history_db=self.history_db(),
            now=self.now,
            load_spec=self.load_spec,
            load_valid_spec=self.load_valid_spec,
            max_concurrent_runs=self.max_concurrent_runs,
            check_budget_default=org_config_mod.check_budget_default(self.settings.org),
        )


def resolve_runtime(env=None, *, service="dast-engine") -> EngineRuntime:
    """Resolve one environment into the record this process runs on.

    `env` governs the whole resolution, so a caller that supplies one takes no fact from the ambient
    process — which is what lets a test drive the engine in-process against its own tree.

    `service` is the name this process's records are journalled under. Each of the two servers passes
    its own; everything else is the CLI.
    """
    effective_env = os.environ if env is None else env
    settings = settings_mod.resolve_settings(effective_env)
    observability.configure(
        service=service, env=effective_env, layout=settings.layout, org=settings.org
    )
    return EngineRuntime(
        settings=settings,
        open_connection=lambda: open_database(settings.layout),
        now=now_utc_z,
        load_spec=lambda name: load_target_spec(settings, name),
        skill_index=lambda: read_skill_index(settings.layout),
        check_skill=check_skill_resolver(settings.layout),
        max_concurrent_runs=max_concurrent_runs(effective_env),
        engine_dir=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    )
