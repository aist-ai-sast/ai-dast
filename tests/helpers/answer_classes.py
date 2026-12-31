"""Every class an agent's answer can have, each as a contract of its own."""

from dataclasses import replace

from dastlib.workflow.agent_contracts import AGENT_CONTRACTS


def each_answer_class():
    """`(contract name, contract)` once for each answer class: a contract whose packet decides the class has several."""
    for name, contract in AGENT_CONTRACTS.items():
        for model in (contract.result_model,) if contract.result_model else contract.result_kinds.values():
            yield name, replace(contract, result_model=model)
