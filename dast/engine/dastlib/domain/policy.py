"""The `autonomous_policy` vocabulary: what an integrator may register, and what a gate may read.

Here rather than beside the registration code because both sides of one rule read it. The gateway
validates a registration against it; the run's gate declarations answer from it. A gate module that
reached for the gateway's copy would be a run-layer module importing the network-facing layer, and the
assertion below — which runs at import — would then take every engine entry point down for an edit made
on the registration side.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel as kernel_mod, run_folder


class ConnectionMode(StrEnum):
    """How a run reaches its target: the answer to the `connection` gate, which `run.connection` raises.

    Here rather than beside the commands that raise each mode, because the registration vocabulary
    below is foundation that the run layer builds on, never the reverse.
    """

    DIRECT = "direct"
    PROTONVPN = "protonvpn"
    TOR = "tor"


#: Each mode as the text a person types, a policy registers and a gate answer stores.
CONNECTION_MODES = tuple(mode.value for mode in ConnectionMode)

# Each policy key maps to its sub-schema: {field: {allowed_value, ...}}. A run resolves every
# key deterministically from this fixed vocabulary — no free-text gate answers.
POLICY_SCHEMA = {
    "connection": {
        "mode": set(CONNECTION_MODES),
        "on_failure": {"abort", "degrade-direct"},
    },
    "stand_confirmation": {
        "mode": {"authorized"},
    },
    "source_remote_auth": {
        "on_failure": {"continue-caveat", "abort"},
    },
    "source_pin": {
        "on_failure": {"continue-caveat", "abort"},
    },
    "aws_session": {
        "on_unavailable": {"fail", "skip-aws"},
    },
    # Separate from `aws_session`, which answers for a run whose STAND is resolved through AWS: there, no
    # session means nothing to test. This one answers for an asset SOURCE that needs AWS, where no session
    # costs that source's contribution to the pool and the run still tests what the other sources found.
    "aws_asset_source": {
        "on_unavailable": {"fail", "skip-source"},
    },
    "sqlmap": {
        "allow": {True, False},
        "profile": {"non-destructive"},
    },
}

#: Keys a stored policy may still carry and nothing asks about. Dropped wherever a policy is read, so a
#: registration or a deployment config that names one stays valid.
RETIRED_POLICY_KEYS = frozenset({"prod_validation"})


def without_retired_keys(policy):
    """`policy` without the keys this vocabulary retired; a value that is not a mapping is returned as is."""
    if not isinstance(policy, dict):
        return policy
    return {key: fields for key, fields in policy.items() if key not in RETIRED_POLICY_KEYS}


# Conservative fallback: every ambiguous/unavailable path aborts or is disallowed outright.
# A `register` call must supply a full policy; this is only the merge base for omitted keys.
DEFAULT_POLICY = {
    "connection": {"mode": ConnectionMode.DIRECT.value, "on_failure": "abort"},
    "stand_confirmation": {"mode": "authorized"},
    "source_remote_auth": {"on_failure": "abort"},
    "source_pin": {"on_failure": "abort"},
    "aws_session": {"on_unavailable": "fail"},
    # The conservative answer here is to continue, against this block's general direction: failing the run
    # because one of several asset sources is unreachable tests nothing at all, which is the larger loss.
    # The skip is recorded as a degradation, so the smaller pool is never silent.
    "aws_asset_source": {"on_unavailable": "skip-source"},
    "sqlmap": {"allow": False, "profile": "non-destructive"},
}


#: Fields a RUN may answer from `DEFAULT_POLICY` when the stored policy omits them: each default costs the
#: run coverage. Unlisted, a field stays out of the run's policy, which a gate refuses and the contract
#: reads as its run-ending answer.
ASSUMABLE_FIELDS = frozenset({
    ("aws_asset_source", "on_unavailable"),
    ("aws_session", "on_unavailable"),
    ("connection", "on_failure"),
    ("source_pin", "on_failure"),
    ("source_remote_auth", "on_failure"),
    ("sqlmap", "allow"),
    ("sqlmap", "profile"),
})

#: The rest, listed rather than left implicit: each would widen what a run may reach or test. The two sets
#: partition `POLICY_SCHEMA`, so a field added later is classified by somebody rather than by absence.
NON_ASSUMABLE_FIELDS = frozenset({
    ("connection", "mode"),
    ("stand_confirmation", "mode"),
})


class RunPolicy(BaseModel):
    """What one run's `integration-context.json` answers about its gates.

    Beside the vocabulary it is written in, so the question "what did admission register for this gate"
    has one answer rather than one per reader. `registered` is what the gateway stored; `assumed` are
    the fields admission filled from `DEFAULT_POLICY` rather than from the integrator.

    `carried` distinguishes a run with a readable context from one whose policy is empty: the second is
    a policy that declined, and read as one, absence becomes permission. A context this engine cannot
    read as a mapping is carried by nobody and answers like an absent one.
    """

    model_config = ConfigDict(frozen=True)

    carried: bool = False
    registered: dict[str, Any] = Field(default_factory=dict)
    assumed: tuple[tuple[str, str], ...] = ()

    @classmethod
    def from_context(cls, context):
        """Read one `integration-context.json` document, field by field so that one unreadable half
        cannot discard the other. A document that is not a mapping carried no policy."""
        if not isinstance(context, dict):
            return cls()
        registered = context.get("autonomous_policy")
        pairs = context.get("autonomous_policy_assumed") or ()
        return cls(
            carried=True,
            registered=without_retired_keys(registered) if isinstance(registered, dict) else {},
            assumed=tuple(
                (str(pair[0]), str(pair[1]))
                for pair in pairs
                if isinstance(pair, (list, tuple)) and len(pair) == 2
                and str(pair[0]).split(".")[0] not in RETIRED_POLICY_KEYS
            ),
        )

    def answer(self, gate):
        """`(value, answered)` for this gate's policy path.

        `answered` is false for a run whose context this engine cannot read as a document — absent,
        torn, or not a mapping. A policy that omits the key IS answered, with `None`, because absence
        must not read as permission.
        """
        return self.value(gate.policy_key, gate.policy_field), self.carried

    def value(self, key, field):
        """What is registered under this policy path; `None` where nothing is, which permits nothing."""
        block = self.registered.get(key)
        return block.get(field) if isinstance(block, dict) else None

    def answered_from_schema_default(self, gate) -> bool:
        """Whether admission, rather than the integrator, supplied this gate's field."""
        return (gate.policy_key, gate.policy_field) in self.assumed


def run_policy(runs_dir, run_id) -> RunPolicy:
    """This run's registered policy, through the one model that reads the artifact."""
    return RunPolicy.from_context(
        kernel_mod.json_file_or_default(run_folder.integration_context_file(runs_dir, run_id), None)
    )


#: Who authorised a gate's answer, as `GateDegradation.answer_source` and `gate-answers.json` carry it.
#: One classifier, so one field carries one rule; separate writers of it disagree about who authorised
#: an answer.
ANSWER_SOURCES = ("operator", "registered", "schema-default")


def answer_source(policy: RunPolicy, gate, *, attended: bool) -> str:
    """Which of `ANSWER_SOURCES` authorised this gate's answer.

    An attended run's gates are settled by the person at the keyboard whatever its policy holds, and a
    run carrying no policy has no integrator to credit — both answer `operator`. A carried policy
    answers `registered`, or `schema-default` where admission filled the field.
    """
    if attended or not policy.carried:
        return "operator"
    return "schema-default" if policy.answered_from_schema_default(gate) else "registered"


class GateNotRegistrable(ValueError):
    """A gate declares an answer no integrator could register, or one no person has to give."""


def refuse_unregistrable_gate(gate):
    """Refuse a gate declaration whose answer this vocabulary cannot carry.

    Four ways a declaration is unanswerable or too weak, and every one of them is invisible until a run
    reaches the gate:

    - the key is outside `POLICY_SCHEMA`, so `validate_policy` rejects it at registration and
      `merge_policy` drops a supplied value — no registration can answer it;
    - the key has no such field, the same failure one level down;
    - the pair is in neither classification set, so nothing decides whether a default may answer it;
    - an operator-input gate names an ASSUMABLE field, which `policy_for_run` fills from
      `DEFAULT_POLICY` — the run would then answer, from a default, the one question it exists to put
      to a person.

    Raised for the caller to fail on, so a declaration is judged where it is declared.
    """
    if not gate.policy_key:
        return
    path = f"{gate.policy_key}.{gate.policy_field}"
    if gate.policy_key not in POLICY_SCHEMA:
        raise GateNotRegistrable(
            f"gate {gate.name!r} answers from {path!r}, which is not a key of POLICY_SCHEMA "
            f"({', '.join(sorted(POLICY_SCHEMA))})")
    if gate.policy_field not in POLICY_SCHEMA[gate.policy_key]:
        raise GateNotRegistrable(
            f"gate {gate.name!r} answers from {path!r}, and {gate.policy_key!r} has no field "
            f"{gate.policy_field!r}")
    classified = (gate.policy_key, gate.policy_field)
    if classified not in ASSUMABLE_FIELDS | NON_ASSUMABLE_FIELDS:
        raise GateNotRegistrable(
            f"gate {gate.name!r} answers from {path!r}, which is in neither ASSUMABLE_FIELDS nor "
            "NON_ASSUMABLE_FIELDS")
    if gate.takes_value and classified in ASSUMABLE_FIELDS:
        raise GateNotRegistrable(
            f"gate {gate.name!r} takes the operator's own answer from {path!r}, which is assumable — a "
            "schema default would grant the permission the gate exists to ask for")


#: What an integrator may be granted on a run's queue. Defined here, beside the autonomous policy the
#: deployment already reads, so the deployment validates against the engine's own vocabulary instead
#: of a copy that drifts from it.
QUEUE_CAPABILITIES = ("queue:read", "queue:control", "run:annotate")
TARGET_ONBOARDING_CAPABILITY = "targets:onboard"
INTEGRATION_CAPABILITIES = (*QUEUE_CAPABILITIES, TARGET_ONBOARDING_CAPABILITY)
