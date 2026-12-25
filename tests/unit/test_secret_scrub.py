"""Behavioural tests for the credential scrubber.

This module is the single control between a captured command line and a published report, and until now
it had no test of any kind — which is how a token-shape pattern that matched nothing could have been
added and stayed (register entries A30, A31). It is a pure function over text, so none of this needs a
run fixture.

Inputs that stand for a real credential are derived from the code that mints it, never typed as a
literal: a literal pins the shape the author believed in, which is the mistake A30 records.
"""

import io
import json

import yaml
from dastlib import secret_scrub
from dastlib.gateway import integrators as integrators_mod

TRUNCATION_MARK = "…«token-truncated»"


def test_escaped_and_chunk_boundary_secret_outputs_are_not_exportable_artifacts():
    secret = 'synthetic-quote"newline\ncredential'
    redactor = secret_scrub.ProjectRedactor([(secret, "test.password")], [])
    serialized = json.dumps({"password": secret})
    assert json.dumps(secret)[1:-1] not in redactor(serialized)
    source = io.BytesIO(b"x" * (64 * 1024 - 3) + secret.encode() + b"end")
    assert redactor.contains_known_secret(source)
    assert not redactor.contains_known_secret(io.BytesIO(b"non-secret build artifact"))


def test_provider_auth_refresh_redacts_old_and_new_session_tokens(tmp_path, monkeypatch):
    path = tmp_path / ".credentials.json"
    before, after = "synthetic-old-oauth-token", "synthetic-new-oauth-token"
    path.write_text(json.dumps({"claudeAiOauth": {"accessToken": before}}))
    original_stat, same_tick = secret_scrub.os.stat, path.stat()
    monkeypatch.setattr(secret_scrub.os, "stat", lambda candidate, *args, **kwargs:
                        same_tick if str(candidate) == str(path) else original_stat(candidate, *args, **kwargs))
    redactor = secret_scrub.ProjectRedactor((), ()).including((), credential_path=str(path))
    assert before not in redactor(before)
    path.write_text(json.dumps({"claudeAiOauth": {"accessToken": after}}))
    recorded = redactor(before + " " + after)
    assert before not in recorded
    assert after not in recorded


def test_project_artifacts_hide_configured_model_credentials_after_rotation(tmp_path, monkeypatch):
    auth = tmp_path / "provider"
    auth.mkdir()
    credentials = auth / ".credentials.json"
    before, after = "provider-session-before", "provider-session-after-"
    credentials.write_text(json.dumps({"claudeAiOauth": {"accessToken": before}}))
    config = tmp_path / "org.yaml"
    config.write_text(yaml.safe_dump({"claude": {"backends": {
        "subscription": {"auth_directory": str(auth)},
        "gateway": {"base_url": "http://localhost:11434", "model": "local-model", "auth_token_env": "MODEL_ACCESS"},
    }}}))
    monkeypatch.setenv("DAST_ORG_CONFIG", str(config))
    monkeypatch.setenv("MODEL_ACCESS", "opaque-model-access-before")
    redactor = secret_scrub.project_redactor(str(tmp_path), str(tmp_path / "absent.db"))
    assert before not in redactor.payload({"result": before})["result"]
    assert "opaque-model-access-before" not in redactor("opaque-model-access-before")
    credentials.write_text(json.dumps({"claudeAiOauth": {"accessToken": after}}))
    monkeypatch.setenv("MODEL_ACCESS", "opaque-model-access-after")
    output = redactor.payload({"result": [before, after, "opaque-model-access-before", "opaque-model-access-after"]})
    for value in (before, after, "opaque-model-access-before", "opaque-model-access-after"):
        assert value not in json.dumps(output)
        assert redactor.contains_known_secret(io.BytesIO(value.encode()))


def test_one_operation_reads_the_credential_sources_once_however_many_strings_it_holds():
    """Reading per string would make a write's cost grow with the ledger."""
    reads = []

    def load():
        reads.append(1)
        return [("synthetic-provider-token", "provider.token")]

    redactor = secret_scrub.ProjectRedactor((), (), additional_loader=load)

    redacted = redactor.payload({"rows": [{"text": "synthetic-provider-token", "n": index} for index in range(50)]})

    assert "synthetic-provider-token" not in json.dumps(redacted)
    assert len(reads) == 1


def test_a_session_redactor_covers_the_project_and_the_connection_in_one_operation():
    project = secret_scrub.ProjectRedactor([("synthetic-project-secret", "shop.password")], [])
    session = project.including([("synthetic-model-token", "model.token")])

    assert session.payload(["synthetic-project-secret", "synthetic-model-token"]) == [
        "«redacted:shop.password»", "«redacted:model.token»"]
    assert project("synthetic-model-token") == "synthetic-model-token"


def _hashes_for(*secrets):
    return frozenset(secret_scrub.hash_token_secret(s) for s in secrets)


def test_the_digest_this_module_computes_matches_the_one_integrators_stores():
    """`secret_scrub` duplicates the digest rather than importing the gateway module, so that the hook does
    not pull the integrator runtime into every Bash call. This is the pin that keeps the two in step."""
    _public_id, secret = integrators_mod.generate_token()
    assert secret_scrub.hash_token_secret(secret) == integrators_mod.hash_secret(secret)


def test_a_minted_gateway_token_is_truncated_by_identity_not_by_shape():
    """The `integrator add` and `rotate` commands print this token to stdout, which the activity hook
    captures. It is not in the credentials store — only its digest is — so identifying it by digest is what
    catches it, with no form to guess."""
    public_id, secret = integrators_mod.generate_token()
    captured = f"  token:     {public_id}.{secret}"

    scrubbed = secret_scrub.redact_minted_tokens(captured, _hashes_for(secret))

    assert secret not in scrubbed, "the minted secret survived redaction"
    assert TRUNCATION_MARK in scrubbed, "the token was not recognised at all"


def test_a_token_this_system_did_not_mint_is_left_alone():
    """The whole point of identifying by digest: a string of the same shape that is not ours is not
    touched. A shape pattern cannot make this distinction, and every version of one that matched a real
    token also matched ordinary evidence."""
    _ours, our_secret = integrators_mod.generate_token()
    _theirs, their_secret = integrators_mod.generate_token()
    line = f"Bearer {_theirs}.{their_secret}"

    assert secret_scrub.redact_minted_tokens(line, _hashes_for(our_secret)) == line


def test_a_token_is_recognised_through_shell_quoting_and_json_punctuation():
    """Captured command lines wrap the token in quotes, and captured JSON puts a comma after it."""
    public_id, secret = integrators_mod.generate_token()
    hashes = _hashes_for(secret)

    for line in (
        f"curl -H 'Authorization: Bearer {public_id}.{secret}' https://target.example.com/api",
        f'{{"token": "{public_id}.{secret}", "kind": "dast"}}',
        f"  token:     {public_id}.{secret}",
    ):
        scrubbed = secret_scrub.redact_minted_tokens(line, hashes)
        assert secret not in scrubbed, f"the secret survived in: {line!r}"


def test_a_token_is_redacted_whatever_punctuation_the_capture_puts_after_it():
    """A captured line ends a token with whatever the surrounding prose ends with, and the trim set decides
    whether the word is even considered. A full stop made `count(".")` two, so the word was not a candidate at
    all and a live minted secret reached `activity.jsonl` intact; `!` and `?` were simply absent from the set.

    One case per punctuation class the trim now covers, because a set that is wrong for one character is the
    defect — checking a single representative is what let three of these through (register `A77`).
    """
    public_id, secret = integrators_mod.generate_token()
    hashes = _hashes_for(secret)
    for frame in ('{}', '"{}"', "'{}'", "{}.", "{}!", "{}?", "{},", "{};", "({})", "[{}]", "<{}>", "`{}`",
                  "{}...", "token={}", 'token":"{}"'):
        text = "used " + frame.format(f"{public_id}.{secret}") + " next"
        scrubbed = secret_scrub.redact_minted_tokens(text, hashes)
        assert secret not in scrubbed, f"the secret survived framing {frame!r}"
        assert public_id in scrubbed, f"the id was lost with framing {frame!r}, so evidence cannot say which token"


def test_a_legacy_alphabet_id_is_still_redacted():
    """The deployed gateway keeps minting base64url ids until it is redeployed (`A68`), so the scrubber has to
    keep handling an id containing `-` or `_` — and `generate_token` no longer produces one, which means no
    other test in this suite feeds that shape through here any more.
    """
    legacy_id = "-zzEn2AGTN2j"
    _, secret = integrators_mod.generate_token()
    scrubbed = secret_scrub.redact_minted_tokens(f"Bearer {legacy_id}.{secret}", _hashes_for(secret))
    assert secret not in scrubbed
    assert scrubbed.startswith(f"Bearer {legacy_id}"), "a leading `-` must not be trimmed off the id"


def test_truncation_keeps_exactly_the_public_id():
    """Evidence has to keep showing which token was presented, and the kept prefix is asserted rather than
    left to coincide with whatever `_TOKEN_KEEP_CHARS` happens to be."""
    public_id, secret = integrators_mod.generate_token()

    scrubbed = secret_scrub.redact_minted_tokens(f"Bearer {public_id}.{secret}", _hashes_for(secret))

    assert scrubbed.split(TRUNCATION_MARK)[0].endswith(public_id), (
        "the surviving prefix is not exactly the public id, so truncation is not where it is claimed"
    )
    assert secret[:4] not in scrubbed, "the first characters of the secret survived truncation"


def test_no_identification_available_leaves_the_text_alone_rather_than_pretending():
    """`minted_token_hashes` returns None when the database cannot be read, which the caller records as
    unavailable. Redacting nothing is the honest result; the danger is a log that reads as scrubbed."""
    public_id, secret = integrators_mod.generate_token()
    line = f"Bearer {public_id}.{secret}"

    assert secret_scrub.redact_minted_tokens(line, None) == line
    assert secret_scrub.redact_minted_tokens(line, frozenset()) == line


def test_a_jwt_is_truncated():
    header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ"
    signature = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    scrubbed = secret_scrub.redact(f"curl -H 'Authorization: Bearer {header}.{payload}.{signature}'", [])

    assert signature not in scrubbed
    assert TRUNCATION_MARK in scrubbed


def test_a_product_prefixed_bearer_token_is_truncated():
    token = "fixture-bearer-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
    settings = secret_scrub.RedactionSettings(token_prefixes=("fixture-bearer-",))
    scrubbed = secret_scrub.redact(f"authKey={token}", [], token_patterns=settings.patterns())

    assert token not in scrubbed
    assert TRUNCATION_MARK in scrubbed


# The shapes a loose version of the gateway-token pattern truncated: a graded report filename, source
# lines, an already-redacted reference, a request line, a run path and a template path. These examples
# are invented inputs with the punctuation and lengths legitimate evidence can contain.
EVIDENCE_THAT_MUST_SURVIVE = (
    "toy-catalog_High_CVSS7.3_bookmark-owner-comparison_REGRESSION.html",
    "toy-reader_Medium_CVSS5.3_sample-label-preview-escaping-and-more.html",
    "const root = this.sanitizer.bypassSecurityTrustResourceUrl(url)",
    "plan_state_mod.sync_plan_queues_from_state(ctx, run_id)",
    "«redacted:integration_gateway.admin_service_account_token»",
    "GET https://target.example.com/api/v2/users?id=41 -> 200",
    "wrote dast/runtime/runs/2026-06-22_qa_light/activity.jsonl",
    "see report-templates/finding.html.j2 for the layout",
)


def test_recorded_evidence_is_not_truncated_as_if_it_were_a_token():
    """Kept after the shape pattern for our own token was removed: these invented nonsecret strings
    must survive both token-pattern and digest-based redaction."""
    _public_id, secret = integrators_mod.generate_token()
    hashes = _hashes_for(secret)
    patterns = secret_scrub.RedactionSettings(token_prefixes=("fixture-bearer-",)).patterns()
    for line in EVIDENCE_THAT_MUST_SURVIVE:
        assert secret_scrub.redact(line, [], token_patterns=patterns) == line, (
            f"pattern redaction altered evidence: {line!r}"
        )
        assert secret_scrub.redact_minted_tokens(line, hashes) == line, f"digest pass altered: {line!r}"


def test_a_credentials_store_value_is_removed_outright_and_names_its_ref(tmp_path):
    """Two rules, deliberately different: store values are matched exactly and removed, because a report
    never needs the password — only the ref that names the account."""
    creds = tmp_path / "creds.json"
    creds.write_text(
        json.dumps({"cloud": {"admin": {"email": "qa@example.com", "password": "hunter2-not-real-value"}}}),
        encoding="utf-8",
    )
    secrets = secret_scrub.load_credential_secrets(str(creds))

    scrubbed = secret_scrub.redact("login as qa@example.com with hunter2-not-real-value", secrets)

    assert "hunter2-not-real-value" not in scrubbed
    assert "«redacted:cloud.admin.password»" in scrubbed
    assert "qa@example.com" in scrubbed, "an identifier was scrubbed, which damages the evidence"


def test_an_identifier_key_is_not_treated_as_a_secret(tmp_path):
    """Reports legitimately name the account they used. `email`, `user` and `provider` carry no secret
    marker, so they must not enter the redaction set at all."""
    creds = tmp_path / "creds.json"
    creds.write_text(
        json.dumps({"cloud": {"user": "operator-name", "provider": "example", "_note": "documentation"}}),
        encoding="utf-8",
    )
    assert secret_scrub.load_credential_secrets(str(creds)) == []


def _store_file(tmp_path, payload):
    creds = tmp_path / "creds.json"
    creds.write_text(json.dumps(payload), encoding="utf-8")
    return str(creds)


def test_a_documentation_field_is_not_a_credential_however_it_is_named(tmp_path):
    """`_cookie` holds the NAME of the product's session cookie and `_token_note` holds prose about a
    token. Read as credentials, their values become global replacements: `session` is an ordinary word and
    a substring of this engine's own job ids, so the run rewrites its own addresses and stops dispatching.
    What the entry's credential is, is the field the schema declares."""
    secrets = secret_scrub.load_credential_secrets(_store_file(tmp_path, {
        "operator@prod": {
            "_cookie": "session",
            "_token_note": "the ingest token is minted in the admin UI",
            "email": "operator@example.com",
            "secret": "Y7-store-value-not-a-real-password",
        },
    }))

    line = "row-floor-ATHN-session settled: the session cookie was minted in the admin UI"
    assert secret_scrub.redact(line, secrets) == line
    assert "Y7-store-value-not-a-real-password" not in secret_scrub.redact(
        "login with Y7-store-value-not-a-real-password", secrets)


def test_coverage_names_every_field_this_engine_cannot_protect(tmp_path):
    """The declared schema protects what it names and nothing else, so the Phase-0 answer names each field
    it did not classify — before the run writes anything, which is the difference between a gap an operator
    closes and one a published report discovers.

    Per field rather than per entry: an entry keeping one credential in a declared field and another in an
    undeclared one yields something either way, so an entry-level answer reports full coverage for exactly
    the shape the gap arrives in. A value too short to replace is named for the same reason — it is
    protected by neither rule."""
    coverage = secret_scrub.credential_coverage(_store_file(tmp_path, {
        "extended@prod": {
            "secret": "Y7-store-value-not-a-real-password",
            "session_blob": "Y7-another-store-value",
            "email": "qa@example.com",
            "_note": "documentation",
        },
        "short@prod": {"token": "abc"},
    }))

    assert coverage["state"] == "read"
    assert coverage["redacted_fields"] == ["secret"]
    assert coverage["unprotected_fields"] == ["extended@prod.session_blob", "short@prod.token"]


def test_a_credential_under_a_documentation_field_is_still_a_credential(tmp_path):
    """The `_` convention marks the field it names, not everything beneath it: the store keeps a mailbox
    password inside a `_mail` block, and a prefix rule applied to the whole subtree stops redacting it."""
    secrets = secret_scrub.load_credential_secrets(_store_file(tmp_path, {
        "outsider@prod": {"_mail": {
            "provider": "example", "mailbox_password": "Y7-mailbox-value-not-real",
        }},
    }))

    assert "Y7-mailbox-value-not-real" not in secret_scrub.redact(
        "imap login Y7-mailbox-value-not-real", secrets)


def test_an_unreadable_store_reports_unavailable_rather_than_clean(tmp_path):
    """None means "redaction unavailable", which the caller records. Returning an empty list instead
    would read as "nothing to redact" and produce a log that looks scrubbed and is not."""
    assert secret_scrub.load_credential_secrets(str(tmp_path / "absent.json")) is None


def test_project_redactor_uses_the_same_exact_value_rule_for_ambient_process_credentials(
        tmp_path, monkeypatch):
    value = "opaque-refresh-value-not-recognisable-by-shape"
    monkeypatch.setenv("CLAUDE_REFRESH_TOKEN", value)

    redactor = secret_scrub.project_redactor(str(tmp_path), str(tmp_path / "absent.db"))

    assert value not in redactor(f"repair error copied {value}")
    assert "redacted:environment.CLAUDE_REFRESH_TOKEN" in redactor(
        f"repair error copied {value}")
