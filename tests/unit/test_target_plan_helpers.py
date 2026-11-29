

from dastlib.run import plan_state as plan_state_mod


def test_resolve_target_env_accepts_mapping_and_applies_overrides(isolated_dast):

    resolved_environment = plan_state_mod.resolved_target_mod.resolve_target_env(
        {
            "environments": {
                "default_tier": "test",
                "host_path": "/api",
                "test": {
                    "host_template": "https://{stand}.example.invalid",
                    "rules": "read-only",
                },
            }
        },
        "qa07",
        host_override="https://override.example.invalid/root",
        rules_override="full",
    )

    assert resolved_environment == {
        "tier": "test",
        "block": {"host_template": "https://{stand}.example.invalid", "rules": "read-only"},
        "host": "https://override.example.invalid/root/api",
        "rules": "full",
    }
