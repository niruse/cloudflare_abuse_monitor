"""One polling cycle per zone: traffic, skip IPs, block list, AbuseIPDB and Under Attack Mode.

An entry has one coordinator per zone. The zones of an entry take turns (ZonePacer), so a
token with many zones never sends its requests all at once.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from . import api, room
from .const import (
    CONF_ZONE_OPTIONS,
    CHECKED_IPS_FILENAME,
    CONF_ABUSEIPDB_TOKEN,
    CONF_API_TOKEN,
    CONF_LEGACY_STORAGE,
    CONF_RECHECK_ENABLED,
    DEFAULT_ABUSE_CONFIDENCE_SCORE,
    DEFAULT_RECHECK_DAYS,
    DEFAULT_SCAN_INTERVAL_MINUTES,
    DEFAULT_UNDER_ATTACK_THRESHOLD,
    DOMAIN,
    EVENT_HIGH_RISK_IP,
    FALLBACK_SECURITY_LEVEL,
    MODE_ACTIVE,
    MODE_MONITOR,
    UNDER_ATTACK_LEVEL,
    ZONE_STAGGER_SECONDS,
)

_LOGGER = logging.getLogger(__name__)

STORAGE_VERSION = 1

# Every entry reads and rewrites the same lookup cache file.
_CACHE_LOCK = asyncio.Lock()


def owned_level_store(hass: HomeAssistant, entry_id: str, zone: dict | None = None) -> Store:
    """Per zone: who turned Under Attack Mode on, the level to restore, and unblocked IPs.

    The zone moved from a v1.6 entry keeps the file it had (named after the entry only).
    """
    if zone is None or zone.get(CONF_LEGACY_STORAGE):
        return Store(hass, STORAGE_VERSION, f"{DOMAIN}.{entry_id}")
    return Store(hass, STORAGE_VERSION, f"{DOMAIN}.{entry_id}.{zone['zone_id']}")


def rules_store(hass: HomeAssistant, zone_id: str) -> Store:
    """Per zone: the original of every custom rule the integration changed to make room.

    Named after the zone only, not the entry: the changed rules stay in Cloudflare when the zone
    or the entry is removed, so the originals stay too, and restore_rules still works after the
    zone is added again. {"ruleset_id": ..., "changes": [...]} (see room.store_changes).
    """
    return Store(hass, STORAGE_VERSION, f"{DOMAIN}.rules.{zone_id}")


class ZonePacer:
    """Shared by the coordinators of one entry: one zone cycle at a time, spaced apart."""

    def __init__(self, gap: float | None = None) -> None:
        self.lock = asyncio.Lock()
        self.gap = ZONE_STAGGER_SECONDS if gap is None else gap
        self._last_zone: str | None = None
        self._next_start = 0.0

    async def run(self, zone_id: str, coro_factory):
        async with self.lock:
            loop = asyncio.get_running_loop()
            wait = self._next_start - loop.time()
            # Right after another zone's cycle: wait the gap. The same zone again: no wait.
            if wait > 0 and self._last_zone not in (None, zone_id):
                await asyncio.sleep(wait)
            try:
                return await coro_factory()
            finally:
                self._last_zone = zone_id
                self._next_start = loop.time() + self.gap


def _read_cache(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            content = f.read()
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(content) if content.strip() else {}
    except ValueError as err:
        _LOGGER.warning("Ignoring unreadable %s: %s", path, err)
        return {}
    return data if isinstance(data, dict) else {}


def _write_cache(path: str, cache: dict) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)
    os.replace(tmp, path)


def parse_cache_entry(value) -> tuple[datetime | None, float | None]:
    """Return (checked_at, score). Entries written before v1.5 are a bare timestamp with no score."""
    if isinstance(value, dict):
        checked, score = value.get("checked"), value.get("score")
    else:
        checked, score = value, None
    try:
        checked_at = datetime.fromisoformat(checked)
    except (TypeError, ValueError):
        return None, None
    if checked_at.tzinfo is None:  # older versions stored naive UTC
        checked_at = checked_at.replace(tzinfo=timezone.utc)
    return checked_at, score


class CloudflareAbuseMonitorCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Fetches everything one zone's sensors show in one pass, every scan_interval_minutes."""

    def __init__(
        self, hass: HomeAssistant, entry: ConfigEntry, zone: dict, pacer: ZonePacer | None = None
    ) -> None:
        self.entry = entry
        self.zone = dict(zone)
        self.pacer = pacer or ZonePacer()
        # Every coordinator of the entry, set by async_setup_entry: an unblocked IP is
        # remembered by every zone that blocks with the same list.
        self.peers: list[CloudflareAbuseMonitorCoordinator] = [self]
        minutes = max(1, int(self.option("scan_interval_minutes", DEFAULT_SCAN_INTERVAL_MINUTES)))
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"Cloudflare {zone['zone_name']}",
            update_interval=timedelta(minutes=minutes),
        )
        self._cache_path = hass.config.path(CHECKED_IPS_FILENAME)
        self._store = owned_level_store(hass, entry.entry_id, zone)
        self._state: dict[str, Any] | None = None
        # (window start, request count, time) from the previous cycle, for the Under Attack delta.
        self._last_count: tuple[str, int, datetime] | None = None
        # visitors/errors/security (Cloudflare's numbers move by the hour) and the zone's settings: read every
        # INSIGHTS_EVERY, not every cycle (the cycle is a minute by default). Kept per part (insights, settings,
        # Web Analytics), so a part whose read failed is read again sooner without the others.
        self._insight_parts: dict[str, _InsightPart] = {}
        # AbuseIPDB's daily lookups, as its last answer reported them. One dict for the whole entry (the key is
        # the entry's), shared by its zones in async_setup_entry.
        self.abuse_quota: dict[str, Any] = {"limit": None, "remaining": None}
        # Cloudflare rate limited (HTTP 429) the automatic add to a block list: list_key -> (no add before this
        # time, the message shown meanwhile). One dict for the whole entry, shared by its zones in
        # async_setup_entry, so every zone that blocks with the same list waits.
        self.list_add_holds: dict[tuple[str, str], tuple[datetime, str]] = {}

    @property
    def zone_id(self) -> str:
        return self.zone["zone_id"]

    @property
    def list_key(self) -> tuple[str, str]:
        return self.zone["account_id"], self.zone["list_id"]

    def list_peers(self) -> list[CloudflareAbuseMonitorCoordinator]:
        """This zone and every other zone of the entry that blocks with the same list."""
        return [peer for peer in self.peers if peer.list_key == self.list_key]

    def option(self, key: str, default):
        """A setting of this zone: its own (options' zone_options, set per zone), else the entry's (before v1.9
        the options were the same for every zone), else the setup's, else ``default``."""
        own = (self.entry.options.get(CONF_ZONE_OPTIONS) or {}).get(self.zone_id) or {}
        if key in own:
            return own[key]
        return self.entry.options.get(key, self.entry.data.get(key, default))

    async def _job(self, func, *args):
        return await self.hass.async_add_executor_job(func, *args)

    @property
    def headers(self) -> dict[str, str]:
        return api.get_headers(self.entry.data[CONF_API_TOKEN])

    async def _try(self, what: str, func, *args):
        """Run one step; a failure is reported on its own sensor instead of blanking all of them."""
        try:
            return await func(*args), None
        except api.CloudflareAuthError as err:
            # Token revoked or a permission removed: ask for a new token instead of retrying.
            raise ConfigEntryAuthFailed(str(err)) from err
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Cloudflare Abuse Monitor: %s failed: %s", what, err)
            return None, str(err) or type(err).__name__

    async def _async_update_data(self) -> dict[str, Any]:
        return await self.pacer.run(self.zone_id, self._async_update_zone)

    async def _async_update_zone(self) -> dict[str, Any]:
        data = self.zone
        headers = self.headers
        now = dt_util.utcnow()
        window = (api.iso_utc(now.replace(hour=0, minute=0, second=0, microsecond=0)), api.iso_utc(now))

        traffic, traffic_err = await self._try(
            "traffic summary", self._job, api.fetch_today_traffic_summary, headers, data["zone_id"],
        )
        skip_ips, skip_err = await self._try(
            "skip IPs", self._job, api.get_skip_ips, data["zone_id"], *window, headers
        )
        list_ips, list_err = await self._try(
            "list IPs", self._job, api.get_current_list_ips, data["account_id"], data["list_id"], headers
        )
        if traffic_err and skip_err and list_err:
            raise UpdateFailed(traffic_err)

        if skip_err or list_err:
            high_risk, high_risk_err = None, skip_err or list_err
        else:
            high_risk, high_risk_err = await self._try(
                "AbuseIPDB check", self._async_high_risk, skip_ips, list_ips, headers, now
            )

        if traffic_err:
            under_attack, under_attack_err = None, traffic_err
        else:
            under_attack, under_attack_err = await self._try(
                "Under Attack Mode", self._async_under_attack, traffic, headers, now
            )

        insights = await self._async_insights(headers, now)

        return {
            **insights,
            "updated_at": dt_util.now(),
            "traffic": _section(
                traffic["requests"] if traffic is not None else None,
                {**traffic, "zone_id": data["zone_id"]} if traffic is not None else {"zone_id": data["zone_id"]},
                traffic_err,
            ),
            "skip_ips": _section(
                len(skip_ips) if skip_ips is not None else None,
                {"skip_ips": skip_ips} if skip_ips is not None else {},
                skip_err,
            ),
            "list_ips": _section(
                len(list_ips) if list_ips is not None else None,
                {"current_list_ips": sorted(list_ips)} if list_ips is not None else {},
                list_err,
            ),
            "high_risk": high_risk or _section(None, {}, high_risk_err),
            "under_attack": under_attack or _section("error", {}, under_attack_err),
        }

    async def _soft(self, what: str, func, *args):
        """Like _try, but a refused read only marks its own sensors (no new token asked for an extra)."""
        try:
            return await self._job(func, *args), None
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Cloudflare Abuse Monitor: %s failed: %s", what, err)
            return None, str(err) or type(err).__name__

    async def _async_insights(self, headers, now) -> dict[str, Any]:
        """The insight sections. Each part is read again once INSIGHTS_EVERY has passed (the last answer kept
        until then); a part whose read failed is read again after a short delay instead, and keeps showing its
        last good answer, with the error, in the meantime."""
        zone_id = self.zone_id
        reads = (
            ("insights", "insights", insight_sections, api.fetch_insights, (headers, zone_id)),
            ("settings", "zone settings", settings_sections, api.fetch_zone_settings, (headers, zone_id)),
            ("web_analytics", "Web Analytics", web_analytics_sections, api.fetch_web_analytics,
             (headers, self.zone["account_id"], self.zone["zone_name"])),
        )
        sections: dict[str, Any] = {}
        for key, what, to_sections, func, args in reads:
            part = self._insight_parts.setdefault(key, _InsightPart())
            if part.next_read is None or now >= part.next_read:
                found, err = await self._soft(what, func, *args)
                if found is not None:
                    part.good, part.good_at = to_sections(found, None), now
                    part.shown, part.next_read = part.good, now + INSIGHTS_EVERY
                else:
                    if part.good is not None and now - part.good_at < INSIGHTS_KEEP:
                        part.shown = {name: {**section, "error": err} for name, section in part.good.items()}
                    else:
                        part.shown = to_sections(None, err)
                    part.next_read = now + self._insights_retry(part)
            sections.update(part.shown)
        return sections

    def _insights_retry(self, part: _InsightPart) -> timedelta:
        """How long after a failed read a part is read again: two cycles (two minutes at least) for a part that
        has answered before, INSIGHTS_RETRY_NEVER for one that never has (a permission the token lacks does not
        cost a request every cycle); never longer than INSIGHTS_EVERY."""
        if part.good is None:
            return INSIGHTS_RETRY_NEVER
        return min(max(2 * self.update_interval, INSIGHTS_RETRY_MIN), INSIGHTS_EVERY)

    async def _async_high_risk(self, skip_ips, list_ips, headers, now) -> dict[str, Any]:
        data = self.zone
        threshold = int(float(self.option("abuse_confidence_score", DEFAULT_ABUSE_CONFIDENCE_SCORE)))
        recheck_days = int(self.option("recheck_days", DEFAULT_RECHECK_DAYS))
        recheck_enabled = bool(self.option(CONF_RECHECK_ENABLED, True))
        mode = self.option("mode", MODE_MONITOR)
        state = await self._async_state()
        # IPs unblocked with the unblock_ip service are never added back automatically.
        candidates = sorted(set(skip_ips) - set(list_ips) - set(state["allowed_ips"]))

        ips_to_check: list[str] = []
        high_risk: list[str] = []
        found_now: list[str] = []  # high risk by a lookup of this cycle: announced once, with an event
        async with _CACHE_LOCK:
            cache = await self._job(_read_cache, self._cache_path)
            changed = False
            stop_lookups = False
            server_errors = 0  # AbuseIPDB 5xx answers in a row
            for ip in candidates:
                checked_at, score = parse_cache_entry(cache.get(ip))
                due = checked_at is None or (recheck_enabled and (now - checked_at).days >= recheck_days)
                # A recheck that cannot be made or fails keeps the score of the last lookup: an address
                # known as high risk stays one until a lookup says otherwise.
                if due and not stop_lookups:
                    ips_to_check.append(ip)
                    result = None
                    try:
                        result = await self._job(api.check_abuse_ip, ip, self.entry.data[CONF_ABUSEIPDB_TOKEN])
                    except api.AbuseIPDBRateLimited:
                        _LOGGER.warning("AbuseIPDB daily quota reached; the remaining IPs wait for a later cycle")
                        self.abuse_quota["remaining"] = 0
                        stop_lookups = True
                    except Exception as err:  # noqa: BLE001
                        _LOGGER.warning("AbuseIPDB unreachable (%s); the remaining IPs wait for a later cycle", err)
                        stop_lookups = True
                    if result is not None and "error" in result:
                        # Not cached, so the IP is looked up again next cycle instead of in recheck_days.
                        status = result.get("status")
                        server_errors = server_errors + 1 if _server_error(status) else 0
                        # A refused key fails for every address. A server error may be about one address, so
                        # only a second one in a row (another address) says the service itself is failing.
                        if status in (401, 403) or server_errors >= 2:
                            _LOGGER.warning(
                                "AbuseIPDB lookup failed (%s); the remaining IPs wait for a later cycle",
                                result["error"])
                            stop_lookups = True
                        else:
                            _LOGGER.warning("AbuseIPDB lookup for %s failed: %s", ip, result["error"])
                    elif result is not None:
                        server_errors = 0
                        score = result["abuse_confidence_score"]
                        cache[ip] = {"checked": now.isoformat(), "score": score, **_lookup_details(result)}
                        changed = True
                        self._note_quota(result)
                        if score >= threshold:
                            found_now.append(ip)
                if score is not None and score >= threshold:
                    high_risk.append(ip)
            details = {ip: _cached_details(cache.get(ip)) for ip in high_risk}
            if changed:
                await self._job(_write_cache, self._cache_path, cache)

        # A known high-risk IP stays a candidate until it is really in the list, so a failed
        # add, or a switch from Monitor to Active, is retried instead of waiting recheck_days.
        # A failed add does not hide the lookups' result: the sensor keeps its count, with the error. Only a
        # refused token is raised (after the events), so a new one is asked for.
        blocked: list[str] = []
        auth_error: api.CloudflareAuthError | None = None
        add_error: str | None = None
        hold = self.list_add_holds.get(self.list_key)
        if hold is not None and now >= hold[0]:
            del self.list_add_holds[self.list_key]
            hold = None
        if mode == MODE_ACTIVE and high_risk and hold is not None:
            add_error = hold[1]
        elif mode == MODE_ACTIVE and high_risk:
            try:
                await self._job(api.add_ips_to_list, data["account_id"], data["list_id"], high_risk, headers)
                blocked = high_risk
            except api.CloudflareAuthError as err:
                auth_error = err
            except api.CloudflareRateLimited as err:
                # Asking again every cycle keeps the limit in force: wait as long as Cloudflare says.
                wait = timedelta(seconds=err.retry_after) if err.retry_after is not None else LIST_ADD_WAIT
                wait = max(wait, LIST_ADD_WAIT_MIN)
                add_error = str(err)
                self.list_add_holds[self.list_key] = (now + wait, add_error)
                _LOGGER.warning(
                    "Cloudflare Abuse Monitor: adding to the block list was rate limited (%s); "
                    "the next try is in %d minutes", err, wait.total_seconds() // 60)
            except Exception as err:  # noqa: BLE001
                add_error = str(err) or type(err).__name__
                _LOGGER.warning("Cloudflare Abuse Monitor: adding to the block list failed: %s", err)
        # An automation can notify on this. Fired once per lookup (so again only after recheck_days), also when
        # the add failed: "blocked" says whether the address is in the list now.
        for ip in found_now:
            self.hass.bus.async_fire(EVENT_HIGH_RISK_IP, {
                "zone": data["zone_name"], "ip": ip, **details[ip], "threshold": threshold, "mode": mode,
                "blocked": ip in blocked,
            })
        if auth_error is not None:
            raise auth_error

        return _section(
            len(high_risk),
            {
                "abuse_confidence_score_threshold": threshold,
                "recheck_days": recheck_days,
                "recheck_enabled": recheck_enabled,
                "mode": mode,
                "high_risk_ip_list": high_risk,
                "high_risk_details": details,
                "ips_to_check": ips_to_check,
                "blocked_ips": blocked,
                "abuseipdb_lookups_left": self.abuse_quota["remaining"],
                "abuseipdb_daily_limit": self.abuse_quota["limit"],
            },
            add_error,
        )

    async def _async_under_attack(self, traffic, headers, now) -> dict[str, Any]:
        zone_id = self.zone_id
        mode = self.option("mode", MODE_MONITOR)
        enabled = bool(self.option("under_attack_mode", False))
        threshold = int(self.option("under_attack_request_threshold", DEFAULT_UNDER_ATTACK_THRESHOLD))
        automation_on = mode == MODE_ACTIVE and enabled

        # The request count is "since midnight UTC"; compare it with the previous cycle of the
        # same day only, so a restart, a missed cycle or midnight never reads as a spike.
        current = int(traffic["requests"])
        previous = self._last_count
        self._last_count = (traffic["from"], current, now)
        delta = None
        if previous and previous[0] == traffic["from"] and now - previous[2] <= 2 * self.update_interval:
            delta = current - previous[1]

        owned = await self._async_state()
        level = await self._job(api.get_security_level, zone_id, headers)

        if automation_on and delta is not None and delta >= threshold and level != UNDER_ATTACK_LEVEL:
            await self._job(api.set_security_level, zone_id, headers, UNDER_ATTACK_LEVEL)
            await self._async_save_state(enabled_by_us=True, restore_level=level, manual=False)
            level = UNDER_ATTACK_LEVEL
        elif not automation_on and owned["enabled_by_us"] and not owned["manual"]:
            # Switched off after it fired: undo our own change only, back to the level it replaced.
            # A level set with the switch is left alone; the switch turns it off.
            if level == UNDER_ATTACK_LEVEL:
                restore = owned["restore_level"] or FALLBACK_SECURITY_LEVEL
                await self._job(api.set_security_level, zone_id, headers, restore)
                level = restore
            await self._async_save_state(enabled_by_us=False, restore_level=None, manual=False)

        active = level == UNDER_ATTACK_LEVEL
        attrs = {
            "mode": mode,
            "enabled": enabled,
            "threshold": threshold,
            "current_request_count": current,
            "last_request_count": previous[1] if delta is not None else None,
            "delta": delta,
            "security_level": level,
            "under_attack_mode_active": active,
            "enabled_by_integration": owned["enabled_by_us"],
        }
        if mode != MODE_ACTIVE:
            attrs["reason"] = "Monitor mode is active"
        elif not enabled:
            attrs["reason"] = "Automatic Under Attack Mode is disabled"
        return _section("on" if active else "off", attrs)

    async def _async_state(self) -> dict[str, Any]:
        if self._state is None:
            stored = await self._store.async_load() or {}
            self._state = {
                "enabled_by_us": bool(stored.get("enabled_by_us")),
                "restore_level": stored.get("restore_level"),
                "manual": bool(stored.get("manual")),
                "allowed_ips": list(stored.get("allowed_ips") or []),
            }
        return self._state

    async def _async_save_state(self, **changes) -> None:
        state = await self._async_state()
        state.update(changes)
        await self._store.async_save(state)

    # --- actions for the switch and the services ------------------------------------

    async def _call(self, func, *args):
        try:
            return await self._job(func, *args)
        except api.CloudflareAuthError as err:
            self.entry.async_start_reauth(self.hass)
            raise ConfigEntryAuthFailed(str(err)) from err

    async def async_set_under_attack(self, on: bool) -> None:
        """The Under Attack switch: on remembers the level it replaces, off restores it."""
        zone_id = self.zone_id
        headers = self.headers
        state = await self._async_state()
        level = await self._call(api.get_security_level, zone_id, headers)
        if on:
            if level != UNDER_ATTACK_LEVEL:
                await self._call(api.set_security_level, zone_id, headers, UNDER_ATTACK_LEVEL)
                await self._async_save_state(enabled_by_us=True, restore_level=level, manual=True)
        else:
            if level == UNDER_ATTACK_LEVEL:
                restore = (state["restore_level"] if state["enabled_by_us"] else None) or FALLBACK_SECURITY_LEVEL
                await self._call(api.set_security_level, zone_id, headers, restore)
            await self._async_save_state(enabled_by_us=False, restore_level=None, manual=False)
        await self.async_request_refresh()

    def _note_quota(self, result: dict) -> None:
        for key in ("limit", "remaining"):
            if result.get(f"quota_{key}") is not None:
                self.abuse_quota[key] = result[f"quota_{key}"]

    async def async_check_ip(self, ip: str) -> dict[str, Any]:
        """Look one IP up now; a score is cached like the automatic lookups."""
        result = await self._job(api.check_abuse_ip, ip, self.entry.data[CONF_ABUSEIPDB_TOKEN])
        result.pop("status", None)
        if "error" not in result:
            self._note_quota(result)
            async with _CACHE_LOCK:
                cache = await self._job(_read_cache, self._cache_path)
                cache[ip] = {"checked": dt_util.utcnow().isoformat(), "score": result["abuse_confidence_score"],
                             **_lookup_details(result)}
                await self._job(_write_cache, self._cache_path, cache)
        return result

    async def _async_set_allowed(self, ip: str, allowed: bool) -> None:
        state = await self._async_state()
        if allowed and ip not in state["allowed_ips"]:
            await self._async_save_state(allowed_ips=[*state["allowed_ips"], ip])
        elif not allowed and ip in state["allowed_ips"]:
            await self._async_save_state(allowed_ips=[a for a in state["allowed_ips"] if a != ip])

    async def async_restore_rules(self) -> dict[str, Any]:
        """Undo the rule changes made to make room, and remove the integration's own rules."""
        store = rules_store(self.hass, self.zone_id)
        stored = await store.async_load() or {}
        report = await self._call(room.restore_rules, self.zone_id, stored, self.headers)
        remaining = report.pop("remaining")
        if remaining:
            await store.async_save({**stored, "changes": remaining})
            _LOGGER.warning(
                "Zone %s: these rules were changed after the integration changed them and were "
                "left as they are: %s", self.zone["zone_name"], ", ".join(report["skipped"]),
            )
        else:
            await store.async_remove()
        return report

    async def async_block_ip(self, ip: str) -> None:
        data = self.zone
        await self._call(api.add_ips_to_list, data["account_id"], data["list_id"], [ip], self.headers)
        for peer in self.list_peers():
            await peer._async_set_allowed(ip, False)
        await self.async_request_refresh()

    async def async_unblock_ip(self, ip: str) -> bool:
        """Remove ip from the list and never add it back automatically. False: it was not listed."""
        data = self.zone
        items = await self._call(api.get_list_items, data["account_id"], data["list_id"], self.headers)
        item_id = items.get(ip)
        if item_id is None:
            return False  # nothing changes: the IP is not exempted from Active mode either
        await self._call(api.remove_list_items, data["account_id"], data["list_id"], [item_id], self.headers)
        # The list is shared: no zone that blocks with it may add the IP back in Active mode.
        for peer in self.list_peers():
            await peer._async_set_allowed(ip, True)
        await self.async_request_refresh()
        return True


def _section(value, attrs: dict, error: str | None = None) -> dict[str, Any]:
    return {"value": value, "attrs": attrs, "error": error}


# What AbuseIPDB says about an address besides its score: kept in the cache, shown for the high-risk addresses
# and sent with the event. cache key -> the key in check_abuse_ip's answer.
_DETAILS = {"country": "countryCode", "usage_type": "usageType", "isp": "isp", "domain": "domain",
            "total_reports": "totalReports", "last_reported": "lastReportedAt"}


def _server_error(status) -> bool:
    """True for an AbuseIPDB answer with a 5xx status."""
    return isinstance(status, int) and status >= 500


def _lookup_details(result: dict) -> dict[str, Any]:
    return {key: result[source] for key, source in _DETAILS.items() if result.get(source) is not None}


def _cached_details(value) -> dict[str, Any]:
    """The score and details of a cache entry (an entry written before v2.2 has the score only)."""
    if not isinstance(value, dict):
        return {"score": None}
    return {"score": value.get("score"), **{key: value[key] for key in _DETAILS if key in value}}


# After Cloudflare rate limits the add to the block list: the wait when it names none, and the shortest wait.
LIST_ADD_WAIT = timedelta(minutes=5)
LIST_ADD_WAIT_MIN = timedelta(minutes=1)

INSIGHTS_EVERY = timedelta(minutes=15)
# After a failed read: the shortest wait before a part that has answered before is read again, the wait for a
# part that never has, and how long a part's last good answer is still shown (with the error) while it fails.
INSIGHTS_RETRY_MIN = timedelta(minutes=2)
INSIGHTS_RETRY_NEVER = timedelta(minutes=5)
INSIGHTS_KEEP = timedelta(hours=1)


@dataclass
class _InsightPart:
    """One separately read part of the insights: what its sensors show now, its last good answer, its next read."""

    shown: dict[str, Any] = field(default_factory=dict)
    good: dict[str, Any] | None = None
    good_at: datetime | None = None
    next_read: datetime | None = None

# section -> (its value in fetch_insights' answer, the answer's keys shown as its attributes)
INSIGHT_SECTIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "visitors": ("visitors", ("visitors_7d", "visitors_30d", "visitors_change_7d_pct", "daily")),
    "page_views": ("page_views", ("page_views_7d", "page_views_30d", "page_views_change_7d_pct")),
    "traffic_vs_usual": ("requests_vs_usual_pct", ("requests",)),
    "errors": ("errors_5xx", ("errors_4xx", "error_ratio_pct", "statuses", "error_paths_24h")),
    "cache": ("cache_ratio_pct", ("bandwidth_mb", "cached_mb")),
    "countries": ("countries", ()),
    "security_events": ("security_events_24h", ("threats", "security_events_capped", "security_by_action",
                                                "security_top_countries", "security_top_paths")),
    "blocked": ("blocked_requests_24h", ("blocked_ips_24h", "blocked_capped", "blocked_top_ips",
                                         "blocked_top_countries", "blocked_top_paths")),
}


# section -> (its value in fetch_web_analytics' answer, the answer's keys shown as its attributes)
WEB_ANALYTICS_SECTIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "real_visits": ("real_visits", ("real_visits_7d", "real_visits_30d", "real_countries", "real_devices",
                                    "real_daily")),
    "real_page_views": ("real_page_views", ("real_page_views_7d", "real_page_views_30d")),
}


def settings_sections(found: dict | None, error: str | None) -> dict[str, Any]:
    """fetch_zone_settings' answer -> the settings section (its value: the SSL mode)."""
    return {"settings": _section(found.get("ssl") if found else None, found or {}, error)}


def web_analytics_sections(found: dict | None, error: str | None) -> dict[str, Any]:
    """fetch_web_analytics' answer -> the two Web Analytics sections (each with the answer's date)."""
    if found is None:
        return {name: _section(None, {}, error) for name in WEB_ANALYTICS_SECTIONS}
    return {name: _section(found.get(value_key), {**{k: found.get(k) for k in attr_keys}, "date": found.get("date")})
            for name, (value_key, attr_keys) in WEB_ANALYTICS_SECTIONS.items()}


def insight_sections(found: dict | None, error: str | None) -> dict[str, Any]:
    """fetch_insights' answer -> one section per insight sensor (each with the answer's date)."""
    out = {}
    for name, (value_key, attr_keys) in INSIGHT_SECTIONS.items():
        if found is None:
            out[name] = _section(None, {}, error)
            continue
        value = found.get(value_key)
        attrs = {k: found.get(k) for k in attr_keys}
        if name == "countries":
            # the state: the country with most requests today; the list as an attribute
            attrs = {"countries": value or []}
            value = value[0]["name"] if value else None
        attrs["date"] = found.get("date")
        out[name] = _section(value, attrs)
    return out
