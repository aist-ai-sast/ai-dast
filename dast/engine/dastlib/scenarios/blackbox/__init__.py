"""The black-box scenario package.

`spec_models` has data-layer responsibilities and `scenario` implements the run-service protocol, which is the
split `scenarios/network/__init__.py` states in full and the reason the adjacent
`scenario-data-modules-never-import-services` contract names the leaf. This scenario owns no commands: it adds
no step the core does not already offer, which is what distinguishes it from the source-driven one.
"""
