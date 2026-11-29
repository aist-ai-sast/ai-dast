from dastlib import run_folder
from dastlib.reporting import run_data as run_data_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod


def test_report_steps_remove_only_unconditional_banners(isolated_dast):
    cases = (
        (
            'echo "=== Probe login ==="; curl https://example.invalid/login',
            "Probe login",
            "curl https://example.invalid/login",
        ),
        (
            'export TOKEN=value\necho "=== Probe login ==="\ncurl https://example.invalid/login',
            "Probe login",
            "export TOKEN=value\ncurl https://example.invalid/login",
        ),
        ("echo first; curl https://example.invalid; echo second", "first", "curl https://example.invalid"),
        ("echo banner;\n\necho second\ncurl https://example.invalid", "banner", "curl https://example.invalid"),
        ("probe && echo banner && collect", None, "probe && echo banner && collect"),
        (
            "echo payload > request.txt; curl https://example.invalid",
            None,
            "echo payload > request.txt; curl https://example.invalid",
        ),
    )

    for command, expected_label, expected_command in cases:
        label, clean_command = run_data_mod.describe_step(command)
        if expected_label is not None:
            assert label == expected_label, command
        assert clean_command == expected_command, command


def test_report_steps_preserve_the_shell_command_that_produced_the_evidence(isolated_dast):
    cases = (
        ("curl -s https://example.invalid/data | jq .items", "curl -s https://example.invalid/data | jq .items"),
        (
            'probe "$URL value" && collect || recover |& tee output.log',
            'probe "$URL value" && collect || recover |& tee output.log',
        ),
        ("echo banner; curl https://example.invalid 2>&1", "curl https://example.invalid 2>&1"),
        ("echo banner; curl https://example.invalid 2>errors.log", "curl https://example.invalid 2>errors.log"),
        ("echo banner; curl https://example.invalid 2>>errors.log", "curl https://example.invalid 2>>errors.log"),
        ("echo banner; curl https://example.invalid >&2", "curl https://example.invalid >&2"),
        ("echo banner; curl https://example.invalid &>errors.log", "curl https://example.invalid &>errors.log"),
        ("echo banner; curl https://example.invalid &>>errors.log", "curl https://example.invalid &>>errors.log"),
        ("echo banner; cat <<<payload", "cat <<<payload"),
        ("probe 2 > errors.log", "probe 2 > errors.log"),
        (
            r"probe \>literal __DAST_REDIRECT_0__; curl https://example.invalid 2>errors.log",
            r"probe \>literal __DAST_REDIRECT_0__; curl https://example.invalid 2>errors.log",
        ),
        ('curl "https://example.invalid/unclosed', 'curl "https://example.invalid/unclosed'),
    )

    for command, expected in cases:
        _label, clean_command = run_data_mod.describe_step(command)
        assert clean_command == expected, command

    _label, placeholder_command = run_data_mod.describe_step(
        "echo banner; probe __DAST_REDIRECT_0__; curl https://example.invalid 2>errors.log"
    )
    assert placeholder_command == "probe __DAST_REDIRECT_0__ ; curl https://example.invalid 2>errors.log"

    label, clean_command = run_data_mod.describe_step("jq . payload.json")
    assert (label, clean_command) == ("parse JSON", "jq . payload.json")


def test_host_helpers_normalize_labels_and_probe_urls(isolated_dast):

    snapshot_runtime = snapshot_runtime_mod
    assert snapshot_runtime.host_label("https://qa.example.invalid/path") == "qa.example.invalid"
    assert snapshot_runtime.host_label("qa.example.invalid/") == "qa.example.invalid"
    assert snapshot_runtime.host_probe_url("qa.example.invalid") == "https://qa.example.invalid/"
    assert snapshot_runtime.host_probe_url("http://qa.example.invalid/app") == "http://qa.example.invalid/"
    assert snapshot_runtime.host_probe_url("not a valid host") == ""


def test_endpoint_set_handles_dict_and_list_payloads(isolated_dast):

    dict_payload = {
        "endpoints": {
            "toy-catalog": [
                {"method": "GET", "path": "/users"},
                "/health",
            ],
            "relay": "schema unavailable",
        }
    }
    list_payload = {"endpoints": ["/a", "/b"]}

    assert run_folder.snapshot_endpoints(dict_payload) == {
        "toy-catalog GET /users",
        "toy-catalog /health",
        "relay",
    }
    assert run_folder.snapshot_endpoints(list_payload) == {"/a", "/b"}
