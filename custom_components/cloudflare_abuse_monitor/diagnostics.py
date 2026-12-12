"""Diagnostics with every secret and identifier redacted."""
from __future__ import annotations

import re
from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

TO_REDACT = {
    "api_token",
    "global_token",
    "abuseipdb_token",
    "email",
    "uid_prefix",
    "account_id",
    "zone_id",
    "zone_name",
    "list_id",
}


REDACTED = "**REDACTED**"
# Any Cloudflare id (32 hex), IPv4/IPv6 address or email that an error message may carry,
# e.g. a connection error quoting /accounts/<id>/rules/lists/<id>/items.
_PATTERNS = (
    re.compile(r"\b[0-9a-fA-F]{32}\b"),
    re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b|\b[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:?)*"),
)


def redact_text(text: str | None, entry: ConfigEntry) -> str | None:
    """Remove the entry's identifiers and anything id-, IP- or email-shaped from an error string."""
    if not text:
        return text
    for source in (entry.data, *(entry.data.get("zones") or [])):
        for key in TO_REDACT:
            value = source.get(key)
            if isinstance(value, str) and len(value) >= 4:
                text = text.replace(value, REDACTED)
    for pattern in _PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def _numbered_options(entry: ConfigEntry) -> dict[str, Any]:
    """The options with the per-zone settings keyed zone_1, zone_2, ... instead of by zone id.

    async_redact_data redacts by key name and leaves the keys themselves alone, and zone_options is
    keyed by the zone id. The numbers follow the entry's zones, like the "zones" list below.
    """
    options = dict(entry.options)
    per_zone = options.get("zone_options")
    if not isinstance(per_zone, dict):
        return options
    order = [zone.get("zone_id") for zone in entry.data.get("zones") or [entry.data]]
    known = [zone_id for zone_id in order if zone_id in per_zone]
    others = [zone_id for zone_id in per_zone if zone_id not in known]  # a zone no longer in the entry
    options["zone_options"] = {
        f"zone_{number}": per_zone[zone_id] for number, zone_id in enumerate(known + others, start=1)
    }
    return options


async def async_get_config_entry_diagnostics(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, Any]:
    runtime = getattr(entry, "runtime_data", None)
    coordinators = list(getattr(runtime, "coordinators", {}).values())
    zones = []
    # Zones are numbered, never named: the name and id are redacted like everything else.
    for coordinator in coordinators:
        sections = {}
        if coordinator.data:
            # Values and errors only: the attributes hold visitor IP addresses.
            sections = {
                name: {"value": section.get("value"), "error": redact_text(section.get("error"), entry)}
                for name, section in coordinator.data.items()
                if isinstance(section, dict)
            }
        zones.append({"last_update_success": coordinator.last_update_success, "sections": sections})
    return {
        "entry": {
            "title": REDACTED,
            "version": entry.version,
            "minor_version": entry.minor_version,
            "data": async_redact_data(dict(entry.data), TO_REDACT),
            "options": async_redact_data(_numbered_options(entry), TO_REDACT),
        },
        "zones": zones,
        # One zone (the common case): its sections at the top, as before v1.7.
        "sections": zones[0]["sections"] if len(zones) == 1 else {},
    }
