"""The v2 wire shapes. The request and response contract is these declarations.

`contracts/dast-integration.openapi.json` is generated from them, so nothing here is documented
separately from what is enforced.
"""

from apiflask import Schema
from apiflask.fields import Boolean, Dict, Integer, List, Nested, Raw, String
from marshmallow import EXCLUDE, INCLUDE, RAISE, post_dump, validate

from dastlib.integration_contract import ContractErrorCode, DastRunState, DastTriggerType


class V2TriggerSchema(Schema):
    """What caused this run: one repository and the ref to resolve in it.

    The accepted types are `DastTriggerType`'s own members, so the published contract cannot come
    to document a different set than the engine accepts.
    """

    class Meta:
        unknown = RAISE

    repository_key = String(required=True)
    type = String(required=True, validate=validate.OneOf([kind.value for kind in DastTriggerType]))
    ref = String(required=True)


class V2RetestSubjectSchema(Schema):
    class Meta:
        unknown = RAISE

    finding_id = String(required=True, metadata={"description": "The `unique_id_from_tool` this engine exported."})
    source_run = String(metadata={"description": "The run that reported it; blank takes the latest one."})
    address = String(metadata={"description": "Where to re-test it; blank keeps the address it was found at."})
    note = String(metadata={"description": "What is known about the fix."})
    finding = Dict(metadata={
        "description": "The exported finding, which a finding this engine no longer has on record needs."})


class V2RetestSchema(Schema):
    class Meta:
        unknown = RAISE

    findings = List(Nested(V2RetestSubjectSchema), required=True)
    tier = String(metadata={
        "description": "The environment to re-test on. Naming one other than the target's default, such as "
        "production, is the permission to test there; its own rules still bind the run."})
    stand = String()


class V2RetestPreviewRequestSchema(Schema):
    class Meta:
        unknown = RAISE

    target_id = String(required=True)
    retest = Nested(V2RetestSchema, required=True)
    parameters = Dict(keys=String(), values=Raw(allow_none=True), allow_none=True)


class V2RetestPlaceSchema(Schema):
    tier = String()
    stand = String()
    address = String()


class V2PreviewedFindingSchema(Schema):
    finding_id = String()
    title = String()
    address = String()
    refusal = String()
    places = List(Nested(V2RetestPlaceSchema))


class V2RetestEnvironmentSchema(Schema):
    tier = String()
    stand = String()
    label = String()
    production = Boolean()


class V2RetestPreviewSchema(Schema):
    findings = List(Nested(V2PreviewedFindingSchema))
    environments = List(Nested(V2RetestEnvironmentSchema))
    tier = String()
    stand = String()
    env_rules = String()
    refusal = String()


class V2RunRequestSchema(Schema):
    class Meta:
        unknown = RAISE

    contract_version = String(required=True)
    idempotency_key = String(required=True)
    correlation_id = String(required=True)
    target_id = String(required=True)
    capability_revision = String(required=True)
    # Not required: a target whose scenario declares no REPOSITORY_TRIGGER (the perimeter scenario is the
    # instance) is caused by no commit, so there is nothing for a trigger to name. Whether THIS target
    # owes one is decided in admission, against its capability — not by this schema.
    trigger = Nested(V2TriggerSchema, required=False, allow_none=True)
    # A per-key null is a value, not an absent field: a parameter whose capability schema is nullable
    # (max_checks_per_run is `["integer", "null"]`, null meaning "defer to the spec's then org.yaml's
    # default") is sent as null. `allow_none` on the outer Dict permits a null whole object; the values
    # need their own `allow_none` or a nullable parameter is rejected here before admission ever reads it.
    parameters = Dict(keys=String(), values=Raw(allow_none=True), allow_none=True, required=False)
    retest = Nested(V2RetestSchema, required=False, allow_none=True)


class V2PingResponseSchema(Schema):
    contract_version = String()
    gateway_version = String()
    status = String()


class V2RunAcceptedSchema(Schema):
    contract_version = String()
    run_id = String()
    correlation_id = String()
    status = String()


class V2TargetSchema(Schema):
    id = String()
    display_name = String()
    contract_revision = String()
    capability_revision = String()
    schema_digest = String()
    parameter_schema = Dict()
    defaults = Dict()
    repository_keys = List(String())
    # The three `LaunchRequirement` wire values this target's scenario declares — what an integrator must
    # send or expect, rather than something inferred from `repository_keys` being empty.
    launch_requirements = List(String())
    autonomous_ready = Boolean()


class V2TargetsResponseSchema(Schema):
    contract_version = String()
    etag = String()
    targets = List(Nested(V2TargetSchema))


class V2RunStatusSchema(Schema):
    contract_version = String()
    run_id = String()
    correlation_id = String()
    status = String(metadata={"enum": [state.value for state in DastRunState]})
    selection = Dict(allow_none=True)
    error_code = String(allow_none=True)
    result_ready = Boolean()


class V2LogsQuerySchema(Schema):
    #: Declares the two parameters this read takes. Unknown keys are ignored rather than refused,
    #: so declaring them documents the endpoint without narrowing what it accepts.
    class Meta:
        unknown = EXCLUDE

    cursor = Integer(load_default=0)
    limit = Integer(load_default=100)


class V2LogEventSchema(Schema):
    event_id = Integer()
    level = String()
    message = String()
    timestamp = String(allow_none=True)


class V2LogsResponseSchema(Schema):
    contract_version = String()
    events = List(Nested(V2LogEventSchema))
    next_cursor = Integer()
    has_more = Boolean()


class V2StopResponseSchema(V2RunStatusSchema):
    stop_requested = Boolean()


class V2TriggerResolutionSchema(Schema):
    type = String()
    ref = String()
    resolved_commit = String()
    resolved_at = String()


class V2RunMetadataSchema(Schema):
    class Meta:
        unknown = INCLUDE

    source_commits = Dict(keys=String(), values=String(), required=True)

    @post_dump(pass_original=True)
    def preserve_extensions(self, data, original_data, **_kwargs):
        """Round-trip transport metadata extensions instead of silently dropping them on dump."""
        if isinstance(original_data, dict):
            return {**original_data, **data}
        return data


class V2TerminalResultSchema(Schema):
    contract_version = String()
    run_id = String()
    status = String(metadata={
        "enum": [state.value for state in DastRunState if state.terminal],
    })
    # The same open mapping the status response carries, not a schema of the stand-selection fields:
    # a scenario that selects no stand travels a record saying so, and a schema declaring `stand_id`,
    # `relation` and `distance` serialized that record to `{}` — the run's own answer, dropped at the
    # one endpoint whose job is to deliver it.
    selection = Dict()
    trigger_resolution = Nested(V2TriggerResolutionSchema, allow_none=True)
    dast_run_metadata = Nested(V2RunMetadataSchema)
    report = Dict()
    audit = Dict()


class V2ErrorSchema(Schema):
    code = String(
        metadata={
            "enum": [code.value for code in ContractErrorCode],
        },
    )
    message = String()
    retryable = Boolean()
    correlation_id = String(allow_none=True)
    # The offending input and its admissible values, so a form can point at the field rather than
    # show a sentence. Blank and empty when the refusal is not about one input.
    field = String()
    allowed = List(String())
