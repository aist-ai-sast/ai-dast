"""Resolve scenario and launch-mode dispatch contracts."""

from __future__ import annotations

from dataclasses import dataclass, replace

from dastlib.domain.workflow_models import LaunchMode
from dastlib.scenarios import base, registry


@dataclass(frozen=True)
class ModeDispatch:
    """Sources of launch decisions for one mode."""

    mode: LaunchMode
    contract: str
    operator_input_gates_from: str
    run_parameters_from: str
    run_id_from: str
    supported: bool = True
    blocked_by: str = ""

    def to_dict(self):
        return {
            "mode": str(self.mode),
            "contract": self.contract,
            "supported": self.supported,
            "blocked_by": self.blocked_by,
            "operator_input_gates_from": self.operator_input_gates_from,
            "run_parameters_from": self.run_parameters_from,
            "run_id_from": self.run_id_from,
        }


#: Complete launch-mode dispatch table.
MODES = {
    LaunchMode.ATTENDED: ModeDispatch(
        mode=LaunchMode.ATTENDED,
        contract=".claude/commands/monthly-dast.md",
        operator_input_gates_from="the operator, who is asked and whose silence halts the run",
        run_parameters_from="the invocation arguments, with depth falling back to quarter history",
        run_id_from="the run itself",
    ),
    LaunchMode.UNATTENDED: ModeDispatch(
        mode=LaunchMode.UNATTENDED,
        contract=".claude/commands/scenario-autonomous.md",
        operator_input_gates_from="the run's autonomous_policy in integration-context.json, at each gate's policy_path",
        run_parameters_from="integration-context.json",
        run_id_from="the launcher",
    ),
}


@dataclass(frozen=True)
class ScenarioDispatch:
    """Scenario contract, supported launch modes, and required gates."""

    scenario_type: str
    scenario_contract: str
    modes: tuple[ModeDispatch, ...]
    gates: tuple[base.ScenarioGate, ...]

    def to_dict(self):
        return {
            "scenario_type": self.scenario_type,
            "scenario_contract": self.scenario_contract,
            "launch_modes": {mode.mode: mode.to_dict() for mode in self.modes},
            "operator_input_gates": [
                {
                    "name": gate.name,
                    "policy_path": gate.policy_path,
                    "degrades_to": gate.degrades_to,
                    "why": gate.why,
                }
                for gate in self.gates
                if gate.tag is base.GateTag.OPERATOR_INPUT
            ],
        }


#: Unattended mode cannot choose a worklist that requires operator judgment.
_OPERATOR_SELECTED_HAS_NO_UNATTENDED_ANSWER = (
    "a person chooses what this scenario tests, and the unattended mode auto-passes the confirmation gate "
    "that would be that choice"
)


def mode_for_scenario(scenario, mode):
    """One mode's dispatch for one scenario, with eligibility decided in one shared place.

    Both the capability endpoint and the launch/continue application paths call this function.  Otherwise
    an attended-only scenario can be advertised as blocked while a direct workflow command still starts it.
    """
    selected = LaunchMode(mode)
    declared = MODES[selected]
    # Eligibility is a CONSEQUENCE of what the scenario says it needs, never a separate claim it makes about
    # itself. A scenario that declares its own launchability is one the engine believes on its word; this asks
    # the question the answer actually follows from — is there a person in the loop choosing the worklist.
    if selected is LaunchMode.UNATTENDED and scenario.launch_requirements().operator_selects_worklist():
        return replace(declared, supported=False, blocked_by=_OPERATOR_SELECTED_HAS_NO_UNATTENDED_ANSWER)
    return declared


def for_scenario(scenario_type):
    """The dispatch record for one scenario, in every mode. Raises `UnknownScenario` for a type nothing implements."""
    scenario = registry.resolve(scenario_type)
    return ScenarioDispatch(
        scenario_type=scenario.scenario_type,
        scenario_contract=scenario.contract,
        modes=tuple(mode_for_scenario(scenario, mode) for mode in LaunchMode),
        gates=tuple(gate.qualified(scenario_type) for gate in scenario.gates()),
    )
