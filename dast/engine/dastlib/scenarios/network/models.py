"""What one endpoint of the external view is, for the agent that classifies it.

The record is assembled in `commands.cmd_perimeter_external_view`; this states what each field means, beside
the code that writes it — and the writer serialises through it, so the schema states the shape actually written.
`dast perimeter-view --schema` is what an agent reads instead of this file or the engine's own source.
"""

from __future__ import annotations

from pydantic import ConfigDict, Field

from dastlib.domain.domain_base import ArtifactModel, Count, Counts, Flag, Text, Texts


class PerimeterEndpoint(ArtifactModel):
    """One externally-reachable endpoint: an address set, the names that front it, and what was seen on it.

    `extra="forbid"`, against the base's default: the writer serialises through this model, so a key it adds
    without declaring here is refused where it is written rather than dropped from the schema an agent reads.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    name: Text = Field(
        default="",
        description="The endpoint's canonical name. Findings and `NET-<asset>-<skill>` check ids are "
                    "recorded under this, so it is the asset a verdict names.",
    )
    aliases: Texts = Field(
        default=[],
        description="Other discovered names sharing this address set. They are SEPARATE applications: the "
                    "server routes by Host, so each is swept in its own right — grouping is for choosing a "
                    "slice, never for claiming coverage.",
    )
    ips: Texts = Field(
        default=[],
        description="Every public address this name resolved to that produced any scanner answer — including "
                    "a no-record answer, and an address classified as a provider edge or a tarpit. Only the "
                    "host-classified subset contributes `ports`, `vulns` and `cpes`.",
    )
    ports: Counts = Field(
        default=[],
        description="Port numbers an Internet-wide scanner reached, from the host-classified addresses only "
                    "— not from every entry of `ips`.",
    )
    non_web_ports: Counts = Field(
        default=[],
        description="The subset of `ports` outside the known web-port list. A web service on an unlisted "
                    "port lands here, so it names ports to look at, not a proven protocol.",
    )
    vulns: Texts = Field(
        default=[],
        description="CVE ids the scan source attributes to these ADDRESSES. Unverified leads keyed by IP, "
                    "not by this name — confirm against the deployed build before acting.",
    )
    cpes: Texts = Field(
        default=[],
        description="Product/version identifiers the scan source attributes to these addresses; the input "
                    "to a version-pinned CVE sweep, under the same unverified caveat as `vulns`.",
    )
    role: Text = Field(
        default="",
        description="The service identity this name reduces to once stand and region labels are stripped "
                    "(`svc.test1.example.com` → `svc.example.com`). `network_scope.per_role_cap` slices on "
                    "it so one service's stands cannot fill a run. It is NOT an alias relation, and it is "
                    "routinely unequal to `name`.",
    )
    aws_owned: Flag = Field(
        default=False,
        description="The address belongs to an account in the org's perimeter profiles, so the cloud "
                    "control plane can be asked about it. This, with the discovery sources, is what makes "
                    "a name ours.",
    )
    cloudfront_alias: Flag = Field(
        default=False,
        description="The name is an alias of OUR OWN CloudFront distribution — evidence the endpoint is "
                    "ours. A name whose EVERY address is a third-party shared edge never becomes a record; "
                    "one with a host address alongside a provider address does.",
    )
    keyword: Flag = Field(
        default=False,
        description="The name matched the high-value service-word pattern (`admin`, `api`, `console`, …), "
                    "worth +15 to `score`. It says nothing about ownership.",
    )
    score: Count = Field(
        default=0,
        description="`exposure_score` over the advertised surface — how much attention this endpoint's "
                    "exposure argues for. Selection orders by coverage tier first, then by this.",
    )
