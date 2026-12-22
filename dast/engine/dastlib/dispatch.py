"""Resolve scenario and launch-mode dispatch contracts."""

from __future__ import annotations

from dataclasses import dataclass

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

    def to_dict(self):
        return {
            "mode": str(self.mode),
            "contract": self.contract,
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


def for_scenario(scenario_type):
    """The dispatch record for one scenario, in every mode. Raises `UnknownScenario` for a type nothing implements."""
    scenario = registry.resolve(scenario_type)
    return ScenarioDispatch(
        scenario_type=scenario.scenario_type,
        scenario_contract=scenario.contract,
        modes=tuple(MODES[mode] for mode in LaunchMode),
        gates=tuple(gate.qualified(scenario_type) for gate in scenario.gates()),
    )
