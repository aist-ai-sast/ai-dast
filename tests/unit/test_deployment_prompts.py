import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ANSIBLE_ROOT = PROJECT_ROOT / "deployment"


def _module(name: str):
    if str(ANSIBLE_ROOT) not in sys.path:
        sys.path.insert(0, str(ANSIBLE_ROOT))
    spec = importlib.util.spec_from_file_location(name, ANSIBLE_ROOT / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _prompts():
    return _module("deployment_prompts")


def _healthy_facts(prompts, **overrides):
    payload = {
        "interfaces": ["lo", "eth0", "tun0"],
        "addresses_by_interface": {
            "lo": ["127.0.0.1"],
            "eth0": ["192.168.10.5"],
            "tun0": ["10.42.0.15"],
        },
        "aws_profiles": {"probe-test": "valid"},
        "docker_version": "26.1.4",
        "compose_version": "2.27.0",
        "claude_authenticated": True,
        "port_443_free": True,
        "legacy_gateway_service_active": False,
    }
    payload.update(overrides)
    return prompts.TargetFacts.from_mapping(payload)


def _scripted_operator(answers):
    """Feed prepared answers in order; a prompt with no scripted answer fails the test."""
    remaining = list(answers)

    def ask(prompt):
        if not remaining:
            msg = f"unexpected extra prompt: {prompt}"
            raise AssertionError(msg)
        return remaining.pop(0)

    return ask, remaining


def _complete_answers(target_name):
    return [
        "kali-dast.example.internal",  # host
        "deployer",                    # ssh user
        "dast-gateway.example.internal",  # fqdn
        "tun0",                        # interface
        "10.42.0.15",                  # address
        "",                            # tls mode -> internal_ca default
        "",                            # install root -> default
        "",                            # service user -> default
        "operator",                    # runner user
        "",                            # runner home -> default from runner user
        "",                            # runner PATH -> default from runner home
        "/home/operator/dast-workspace",  # runner engine checkout
        "",                            # instance root -> engine checkout
        "",                            # in-run agent session capacity -> default 5
        "",                            # reserved cores -> blank, the role computes them
        "",                            # reserved memory -> blank, role default
        "",                            # reserved network -> blank, role default
        "",                            # CPU weight -> blank, role default
        "",                            # callback relay host -> blank, no relay
        "",                            # callback relay ssh user -> default root
        "",                            # callback relay zone -> blank
        "",                            # callback relay public address -> blank
        "",                            # callback relay contact -> blank
        "",                            # relay FTP listener -> default on
        "",                            # relay SMB listener -> default off
        "",                            # programmable responder -> default on
        "",                            # NTLM endpoint -> default on
        "",                            # JNDI endpoint -> default on
        "",                            # raw listener -> default on
        "",                            # scanning hosts' staging keys -> none
        "",                            # identity provider on the relay -> default off
        "",                            # identity provider public name -> blank, no relay zone to derive from
        "",                            # port -> default
        "",                            # edge port -> default 443
        "aist-staging",                # integrator name
        "10.50.0.0/24",                # allowed cidrs
        target_name,                   # allowed targets
        "",                            # queue capabilities -> blank, none granted
        "probe-test",                  # aws profiles
        "",                            # rotate token -> default no
        "",                            # max concurrent runs -> default 1
        "",                            # gateway runtime root -> install root default
        "",                            # triage domain -> blank, no triage stack
        "",                            # log-shipping endpoint -> blank, no shipper
        "",                            # metrics scraper cidr -> blank, no metrics port
        "",                            # networks no Docker bridge may take -> blank, none declared
        "",                            # reproducible package slice -> default yes
        "",                            # data disk root -> blank, system disk holds /opt
    ]


def _complete_answers_with_triage(target_name):
    """An operator configures triage while retaining an existing certificate authority."""
    return _complete_answers(target_name)[:-6] + [
        "triage.example.internal",     # triage domain -> opts the stack in
        "dast-admin@example.com",      # acme contact
        "8443",                        # triage edge port, distinct from the gateway's 443
        "",                            # triage runtime root -> role default
        "1000",                        # triage uid
        "1000",                        # triage gid
        "",                            # initialise a new CA -> default no
        "Example Existing CA",          # retained CA identity
        "example-existing-ca.crt",      # retained system trust-store entry
        "",                            # log-shipping endpoint -> blank, no shipper
        "",                            # metrics scraper cidr -> blank, no metrics port
        "",                            # networks no Docker bridge may take -> blank, none declared
        "",                            # reproducible package slice -> default yes
        "",                            # data disk root -> blank
    ]


def _complete_answers_with_log_shipping(target_name):
    """The same session, naming an ingest endpoint. Blank on the endpoint skips the two that follow,
    so the two shapes differ by exactly the questions the opt-in adds."""
    return _complete_answers(target_name)[:-5] + [
        "https://logs.example.internal",  # endpoint -> opts shipping in
        "monitoring",                   # tenant
        "",                             # fail a deploy on no delivery -> default no
        "",                             # metrics scraper cidr -> blank, no metrics port
        "",                             # networks no Docker bridge may take -> blank, none declared
        "",                             # reproducible package slice -> default yes
        "",                             # data disk root -> blank
    ]


OPTED_IN_TARGET = "acme-backend"
LOCAL_ONLY_TARGET = "legacy-local"


@pytest.fixture
def repository_root(tmp_path):
    """
    A two-target repository: one opted into the integration contract, one not.

    Built as a fixture rather than read from dast/targets/ so these tests stay deterministic.
    No checked-in spec currently declares an integration block, so pointing at the real tree
    would silently skip every case that matters here.
    """
    targets = tmp_path / "dast" / "targets"
    (targets / OPTED_IN_TARGET).mkdir(parents=True)
    (targets / LOCAL_ONLY_TARGET).mkdir(parents=True)
    (targets / OPTED_IN_TARGET / "target.yaml").write_text(
        yaml.safe_dump(
            {
                "name": OPTED_IN_TARGET,
                "integration": {
                    "enabled": True,
                    "repository_keys": ["acme-backend"],
                    "parameters": {"schema": {"type": "object"}, "defaults": {}},
                    "autonomous": {"enabled": False},
                },
            },
        ),
        encoding="utf-8",
    )
    (targets / LOCAL_ONLY_TARGET / "target.yaml").write_text(
        yaml.safe_dump({"name": LOCAL_ONLY_TARGET}),
        encoding="utf-8",
    )
    return tmp_path


def test_every_config_field_the_validator_knows_has_a_prompt():
    """
    A new deployment field must not be able to ship without a way to answer it. Without this,
    the helper silently produces configs that the validator then rejects as incomplete.
    """
    prompts = _prompts()
    assert prompts._covered_fields() == prompts.known_config_fields()


@pytest.mark.parametrize("target", [OPTED_IN_TARGET, ""])
def test_a_complete_session_writes_a_config_the_validator_accepts(tmp_path, repository_root, target):
    prompts = _prompts()
    facts = _healthy_facts(prompts)
    ask, remaining = _scripted_operator(_complete_answers(target))

    answers = prompts.run_interactive_session(
        ask=ask,
        emit=lambda _message: None,
        facts=facts,
        repository_root=repository_root,
    )
    output = tmp_path / "gateway.yml"
    prompts.write_config(answers, output)

    assert remaining == [], "not every prompt was answered"
    written = yaml.safe_load(output.read_text(encoding="utf-8"))
    config = _module("deployment_config").GatewayDeploymentConfig.from_mapping(
        written,
        available_addresses=set(facts.all_addresses()),
        available_interfaces=set(facts.interfaces),
    )
    assert config.bind_interface == "tun0"
    assert str(config.bind_address) == "10.42.0.15"
    assert config.allowed_targets == ((target,) if target else ())
    assert config.autonomous_policy["aws_session"] == {"on_unavailable": "fail"}
    module = _module("deployment_config")
    # An instance's file written before the setting was retired still deploys, without it.
    older = {**written["dast_gateway_autonomous_policy"], "prod_validation": {"on_unavailable": "abort"}}
    carried = module.GatewayDeploymentConfig.from_mapping({**written, "dast_gateway_autonomous_policy": older})
    assert carried.autonomous_policy == config.autonomous_policy
    for flag in ("oob_relay_responder", "oob_relay_ntlm", "oob_relay_jndi",
                 "oob_relay_listener", "oob_relay_smb", "oob_relay_ftp", "saml_idp_enabled"):
        module.GatewayDeploymentConfig.from_mapping({**written, flag: False})
        with pytest.raises(module.DeploymentConfigError, match=f"{flag} must be a boolean"):
            module.GatewayDeploymentConfig.from_mapping({**written, flag: "false"})
    for name, accepted, refused in (("dast_host_reserved_cpus", 0, -1),
                                    ("dast_host_reserved_memory_percent", 25, 100),
                                    ("dast_host_reserved_network_percent", 0, 100),
                                    ("dast_workload_cpu_weight", 10000, 0)):
        module.GatewayDeploymentConfig.from_mapping({**written, name: accepted})
        for value in (refused, "2", True):
            with pytest.raises(module.DeploymentConfigError, match=name):
                module.GatewayDeploymentConfig.from_mapping({**written, name: value})


def test_targets_are_found_in_the_instance_the_operator_names_not_in_the_engine_checkout(tmp_path, repository_root):
    """With the engine checked out apart from the instance, the instance's opted-in target is accepted."""
    prompts = _prompts()
    engine_checkout = tmp_path / "engine"
    engine_checkout.mkdir()
    answers = _complete_answers(OPTED_IN_TARGET)
    answers[12] = str(repository_root)  # instance root
    ask, remaining = _scripted_operator(answers)
    messages = []

    session = prompts.run_interactive_session(
        ask=ask, emit=messages.append, facts=_healthy_facts(prompts), repository_root=engine_checkout,
    )

    assert remaining == []
    assert session["dast_gateway_allowed_targets"] == [OPTED_IN_TARGET]
    assert not any("unknown target spec" in message for message in messages)


def test_an_interface_absent_from_the_host_is_rejected_and_re_asked(repository_root):
    """The most common hand-editing mistake: a plausible interface that this host does not have."""
    prompts = _prompts()
    facts = _healthy_facts(prompts)
    answers = _complete_answers(OPTED_IN_TARGET)
    answers.insert(3, "tun9")  # a wrong interface before the correct one
    ask, remaining = _scripted_operator(answers)
    messages = []

    prompts.run_interactive_session(
        ask=ask,
        emit=messages.append,
        facts=facts,
        repository_root=repository_root,
    )

    assert remaining == []
    assert any("not present on the target host" in message for message in messages)


def test_a_target_without_an_integration_contract_is_refused_with_the_file_to_edit(repository_root):
    prompts = _prompts()
    facts = _healthy_facts(prompts)
    answers = _complete_answers(OPTED_IN_TARGET)
    answers.insert(_complete_answers(OPTED_IN_TARGET).index(OPTED_IN_TARGET), LOCAL_ONLY_TARGET)
    ask, remaining = _scripted_operator(answers)
    messages = []

    prompts.run_interactive_session(
        ask=ask,
        emit=messages.append,
        facts=facts,
        repository_root=repository_root,
    )

    assert remaining == []
    combined = " ".join(messages)
    assert "no enabled integration contract" in combined
    assert f"dast/targets/{LOCAL_ONLY_TARGET}/target.yaml" in combined


def test_a_host_that_cannot_run_the_stack_never_produces_a_config(repository_root):
    """Writing a config against an unusable host only moves the failure to a slower step."""
    prompts = _prompts()
    facts = _healthy_facts(prompts, port_443_free=False)
    ask, _remaining = _scripted_operator(_complete_answers(OPTED_IN_TARGET))
    messages = []

    with pytest.raises(prompts.DeploymentPromptAborted):
        prompts.run_interactive_session(
            ask=ask,
            emit=messages.append,
            facts=facts,
            repository_root=repository_root,
        )

    combined = " ".join(messages)
    assert "TCP 443 free" in combined
    assert "docker compose down" in combined


def test_an_expired_aws_profile_prints_the_login_command_without_blocking(repository_root):
    prompts = _prompts()
    facts = _healthy_facts(prompts, aws_profiles={"probe-test": "expired"})
    ask, _remaining = _scripted_operator(_complete_answers(OPTED_IN_TARGET))
    messages = []

    prompts.run_interactive_session(
        ask=ask,
        emit=messages.append,
        facts=facts,
        repository_root=repository_root,
    )

    combined = " ".join(messages)
    assert "aws sso login" in combined
    assert "as operator on the target host" in combined


def test_a_probe_that_could_not_enumerate_interfaces_does_not_reject_every_answer(repository_root):
    """
    A probe reaching a host whose iproute2 has no JSON output returns an empty interface list.
    Treating that as "no interface is valid" would reject every possible answer and loop forever,
    so an empty list must mean "unknown", not "none".
    """
    prompts = _prompts()
    facts = _healthy_facts(prompts, interfaces=[], addresses_by_interface={})
    ask, remaining = _scripted_operator(_complete_answers(OPTED_IN_TARGET))

    answers = prompts.run_interactive_session(
        ask=ask,
        emit=lambda _message: None,
        facts=facts,
        repository_root=repository_root,
    )

    assert remaining == []
    assert answers["dast_gateway_bind_interface"] == "tun0"


def test_missing_claude_authentication_warns_but_still_deploys():
    prompts = _prompts()
    facts = _healthy_facts(prompts, claude_authenticated=False)

    checks = {check.label: check for check in prompts.evaluate_preconditions(facts, ssh_user="deployer")}
    claude = checks["Claude Code authenticated for the scan runner"]

    assert claude.satisfied is False
    assert claude.blocking is False
    assert "claude login" in claude.remedy


def test_an_offline_session_still_validates_shape_without_host_facts(tmp_path, repository_root):
    prompts = _prompts()
    ask, remaining = _scripted_operator(_complete_answers(OPTED_IN_TARGET))
    messages = []

    answers = prompts.run_interactive_session(
        ask=ask,
        emit=messages.append,
        facts=prompts.TargetFacts.unavailable(),
        repository_root=repository_root,
    )

    assert remaining == []
    assert any("not collected" in message for message in messages)
    prompts.write_config(answers, tmp_path / "gateway.yml")


def test_validate_stays_the_default_subcommand_for_the_deployment_wrapper(tmp_path):
    """The role and wrapper call this module without a subcommand; that must keep working."""
    config = _module("deployment_config")
    example = (ANSIBLE_ROOT / "examples" / "deployment.yml").read_text(encoding="utf-8")
    path = tmp_path / "gateway.yml"
    path.write_text(example, encoding="utf-8")

    assert config.main(["--config", str(path)]) == 0
    assert config.main(["validate", "--config", str(path)]) == 0


def test_the_triage_stack_can_be_configured_through_the_one_config(repository_root, tmp_path):
    """The entry point validates this file and rejects unknown fields, so a triage option it does not
    admit is an option an operator cannot set through the one door — only through an --extra-var
    that bypasses every check this module performs."""
    prompts = _prompts()
    ask, _ = _scripted_operator(_complete_answers_with_triage(OPTED_IN_TARGET))
    written = []

    config = prompts.run_interactive_session(
        ask=ask, emit=written.append, facts=_healthy_facts(prompts),
        repository_root=repository_root,
    )

    assert config["dast_triage_domain"] == "triage.example.internal"
    assert config["dast_triage_acme_email"] == "dast-admin@example.com"
    assert config["dast_triage_edge_port"] == 8443
    assert config["dast_triage_initialise_new_ca"] is False
    assert config["dast_triage_ca_name"] == "Example Existing CA"
    assert config["dast_triage_ca_trust_filename"] == "example-existing-ca.crt"

    # And the validator accepts what the session produced — the two halves must agree, or the
    # session writes a file the entry point then refuses.
    _module("deployment_config").GatewayDeploymentConfig.from_mapping(config)


def test_a_reserve_written_earlier_is_kept_by_enter_and_returned_to_the_role_by_a_dash(repository_root):
    prompts = _prompts()
    answers = _complete_answers(OPTED_IN_TARGET)
    place = [question.name for question in prompts.QUESTIONS if question.asked_when is None].index(
        "dast_host_reserved_cpus")
    answers[place + 1] = "-"
    ask, remaining = _scripted_operator(answers)

    config = prompts.run_interactive_session(
        ask=ask, emit=[].append, facts=_healthy_facts(prompts), repository_root=repository_root,
        previous={"dast_host_reserved_cpus": 2, "dast_host_reserved_memory_percent": 30},
    )

    assert not remaining
    assert config["dast_host_reserved_cpus"] == 2
    assert "dast_host_reserved_memory_percent" not in config, "the role's default applies again"


def test_an_identity_provider_takes_its_name_from_the_relay_zone_it_sits_under(repository_root):
    """The certificate the listener presents is the relay zone's wildcard, and a CA issues those one
    level deep — so an operator who answers the zone must not have to work out the name themselves.
    An answered zone derives `idp.<zone>`, which is a name that certificate covers."""
    prompts = _prompts()
    answers = _complete_answers(OPTED_IN_TARGET)
    # The relay block, by the comments in `_complete_answers`: host, ssh user, zone, public address,
    # contact; then six listener questions and the staging keys; then the identity provider's own two.
    # No conditional question before it is asked here, so its place among the others is its place in the answers.
    relay = [question.name for question in prompts.QUESTIONS if question.asked_when is None].index("oob_relay_host")
    answers[relay:relay + 5] = [
        "198.51.100.7", "", "cdn.example.com", "198.51.100.7", "soc@example.com",
    ]
    answers[relay + 12] = "yes"   # run an identity provider
    answers[relay + 13] = ""      # its name -> derived from the zone answered above
    ask, _ = _scripted_operator(answers)

    config = prompts.run_interactive_session(
        ask=ask, emit=[].append, facts=_healthy_facts(prompts), repository_root=repository_root,
    )

    assert config["saml_idp_enabled"] is True
    assert config["saml_idp_hostname"] == "idp.cdn.example.com"
    _module("deployment_config").GatewayDeploymentConfig.from_mapping(config)


def test_log_shipping_can_be_configured_through_the_one_config(repository_root):
    """Naming an endpoint has to reach the tenant and delivery questions: those two are settable only
    here, and an operator who cannot answer them is left with the --extra-var path this module
    exists to replace."""
    prompts = _prompts()
    ask, remaining = _scripted_operator(_complete_answers_with_log_shipping(OPTED_IN_TARGET))

    config = prompts.run_interactive_session(
        ask=ask, emit=lambda _line: None, facts=_healthy_facts(prompts),
        repository_root=repository_root,
    )

    assert remaining == [], "not every scripted answer was consumed"
    assert config["dast_log_shipper_endpoint"] == "https://logs.example.internal"
    assert config["dast_log_shipper_tenant"] == "monitoring"
    assert config["dast_log_shipper_require_delivery"] is False
    _module("deployment_config").GatewayDeploymentConfig.from_mapping(config)


def test_leaving_the_triage_domain_blank_deploys_no_triage_stack(repository_root):
    """A host can carry the gateway alone, and the three follow-up questions must not be asked of an
    operator who said no to the first."""
    prompts = _prompts()
    ask, remaining = _scripted_operator(_complete_answers(OPTED_IN_TARGET))

    config = prompts.run_interactive_session(
        ask=ask, emit=lambda _line: None, facts=_healthy_facts(prompts),
        repository_root=repository_root,
    )

    assert remaining == [], "not every scripted answer was consumed"
    assert not config.get("dast_triage_domain")
    assert "dast_triage_acme_email" not in config or not config["dast_triage_acme_email"]
    _module("deployment_config").GatewayDeploymentConfig.from_mapping(config)


def test_a_data_disk_root_is_written_and_only_an_absolute_non_root_path_is_accepted(repository_root):
    """The data-disk mount point drives the bind mounts the deploy adds, so a relative path or `/` must be
    refused before the host is touched."""
    prompts = _prompts()
    ask, remaining = _scripted_operator(_complete_answers(OPTED_IN_TARGET)[:-1] + ["/srv/dast-data"])

    config = prompts.run_interactive_session(
        ask=ask, emit=lambda _line: None, facts=_healthy_facts(prompts),
        repository_root=repository_root,
    )

    assert remaining == [], "not every scripted answer was consumed"
    assert config["dast_data_root"] == "/srv/dast-data"
    module = _module("deployment_config")
    module.GatewayDeploymentConfig.from_mapping(config)
    for refused in ("/", "srv/dast-data"):
        with pytest.raises(module.DeploymentConfigError):
            module.GatewayDeploymentConfig.from_mapping({**config, "dast_data_root": refused})
