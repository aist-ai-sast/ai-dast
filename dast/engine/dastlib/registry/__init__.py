"""Target-spec resolution and validation.

The package is the core's one route from a target's ``scenario_type`` to the model that owns that spec shape.
Import ``targets`` explicitly; the package root re-exports nothing so importing one model does not load YAML,
JSON Schema, the scenario registry, or the stand-selection services as a side effect.
"""
