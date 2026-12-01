"""Confluence inventory adapter for network discovery."""

from __future__ import annotations

import hashlib
import json
import os
import re
from enum import StrEnum

from bs4 import BeautifulSoup

from dastlib import atlassian as atlassian_mod, kernel as kernel_mod
from dastlib.scenarios.network import assets as assets_mod
from dastlib.scenarios.network.discovery_models import (
    ConfluencePageRecord,
    ConfluenceSource,
    FetchStatus,
    PageExtraction,
)


class ExtractionType(StrEnum):
    """How a configured inventory page is read: named table columns, or every line of the page."""

    TABLE_COLUMNS = "table-columns"
    LINES = "lines"


_DOMAIN_TOKEN = re.compile(r"https?://[^\s<>\]\[()]+|(?:\*\.)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}")


def domains_in_values(values):
    domains = set()
    for value in values:
        for candidate in _DOMAIN_TOKEN.findall(str(value or "")):
            host = assets_mod.normalize_host(candidate.rstrip(".,;:'\""))
            if host:
                domains.add(host)
    return domains


def extract_domains(storage_html: str, extraction: dict) -> PageExtraction:
    """Extract domains only from the configured inventory cells."""
    if not isinstance(extraction, dict):
        raise ValueError("Confluence page extraction must be a mapping")
    kind = str(extraction.get("type") or "")
    soup = BeautifulSoup(storage_html, "html.parser")
    values = []
    matched, available = set(), []
    configured = [str(value).strip() for value in extraction.get("headers") or [] if str(value).strip()]
    if kind == ExtractionType.TABLE_COLUMNS:
        allowed = {value.lower(): value for value in configured}
        if not allowed:
            raise ValueError("table-columns extraction requires at least one header")
        for table in soup.find_all("table"):
            rows = table.find_all("tr")
            if not rows:
                continue
            headers = [cell.get_text(" ", strip=True) for cell in rows[0].find_all(["th", "td"])]
            available.extend(header for header in headers if header)
            indexes = [index for index, header in enumerate(headers) if header.lower() in allowed]
            matched.update(allowed[headers[index].lower()] for index in indexes)
            for row in rows[1:]:
                cells = row.find_all(["td", "th"])
                for index in indexes:
                    if index >= len(cells):
                        continue
                    cell = cells[index]
                    values.append(cell.get_text(" ", strip=True))
                    values.extend(link.get("href", "") for link in cell.find_all("a"))
    elif kind == ExtractionType.LINES:
        values.extend(soup.get_text("\n").splitlines())
        values.extend(link.get("href", "") for link in soup.find_all("a"))
    else:
        raise ValueError("Confluence extraction type must be table-columns or lines")
    return PageExtraction(
        domains=tuple(sorted(domains_in_values(values))),
        matched=tuple(sorted(matched)),
        unmatched=tuple(value for value in configured if value not in matched),
        available=tuple(kernel_mod.dedup_keep_order(available)),
    )


def collect_domains(org, cfg, recon_dir, sources):
    """Collect configured Confluence inventories and persist their source metadata."""
    pages = cfg.get("confluence_pages") or []
    metadata = ConfluenceSource(fetched_at=kernel_mod.now_utc_z())
    domains = set()
    client = None
    if not isinstance(pages, list):
        sources.skipped("confluence", "perimeter.confluence_pages must be a list of typed page mappings")
        metadata.status = FetchStatus.FAILED
        pages = []
    elif not pages:
        sources.skipped("confluence", "no perimeter.confluence_pages are configured")
        metadata.status = FetchStatus.FAILED
    else:
        try:
            client = atlassian_mod.client_from_org(org, "confluence")
        except atlassian_mod.AtlassianError as error:
            metadata.status = FetchStatus.FAILED
            sources.skipped("confluence", str(error))
    for page in pages if client is not None else []:
        page_id = str(page.get("id") or "") if isinstance(page, dict) else ""
        page_name = str(page.get("name") or "") if isinstance(page, dict) else ""
        source_name = f"confluence-page-{page_id or 'invalid'}"
        sources.starting(source_name, page_name)
        try:
            if not isinstance(page, dict):
                raise ValueError("Confluence page configuration must be a mapping")
            response = client.confluence_page(page_id)
            body = response.get("body") if isinstance(response.get("body"), dict) else {}
            storage = body.get("storage") if isinstance(body.get("storage"), dict) else {}
            storage_html = str(storage.get("value") or "")
            if not storage_html:
                raise ValueError("page response has no storage body")
            extracted = extract_domains(storage_html, page.get("extraction") or {})
            if not extracted.domains:
                mismatch = extracted.mismatch_note
                raise ValueError(
                    "configured inventory page yielded zero domains" + (f" — {mismatch}" if mismatch else "")
                )
            domains.update(extracted.domains)
            version = response.get("version") if isinstance(response.get("version"), dict) else {}
            record = ConfluencePageRecord(
                id=page_id,
                name=page_name,
                status=FetchStatus.COMPLETE,
                version=version.get("number") or "",
                body_sha256=hashlib.sha256(storage_html.encode()).hexdigest(),
                extracted_domains=len(extracted.domains),
                headers_matched=extracted.matched,
                headers_unmatched=extracted.unmatched,
            )
            sources.used(
                source_name,
                f"{len(extracted.domains)} domain(s)"
                + (f" {extracted.matched_note}" if extracted.matched_note else ""),
            )
        except (atlassian_mod.AtlassianError, ValueError) as error:
            record = ConfluencePageRecord(
                id=page_id, name=page_name, status=FetchStatus.FAILED, error=str(error), extracted_domains=0,
            )
            metadata.status = FetchStatus.PARTIAL if domains else FetchStatus.FAILED
            sources.skipped(source_name, str(error))
        metadata.pages.append(record)
    if domains and any(record.status == FetchStatus.FAILED for record in metadata.pages):
        metadata.status = FetchStatus.PARTIAL
    kernel_mod.atomic_write(
        os.path.join(recon_dir, "confluence-domains.txt"),
        "\n".join(sorted(domains)) + ("\n" if domains else ""),
    )
    kernel_mod.atomic_write(
        os.path.join(recon_dir, "confluence-source.json"),
        json.dumps(metadata.model_dump(mode="json", exclude_none=True), indent=2, sort_keys=True) + "\n",
    )
    return sorted(domains)
