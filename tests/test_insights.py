"""v2.0 insights: visitors, page views, errors, cache, countries, security events and the zone's TLS settings."""
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from custom_components.cloudflare_abuse_monitor import api
from custom_components.cloudflare_abuse_monitor.coordinator import (
    INSIGHTS_EVERY,
    INSIGHTS_KEEP,
    INSIGHTS_RETRY_NEVER,
    insight_sections,
)

from .conftest import coord, insights, web_analytics

NOW = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc)


def day(date, visitors=10, page_views=20, requests=100, statuses=None, countries=None, cached=50, threats=0):
    return {
        "dimensions": {"date": date}, "uniq": {"uniques": visitors},
        "sum": {"requests": requests, "pageViews": page_views, "threats": threats, "bytes": 2_000_000,
                "cachedBytes": 1_000_000, "cachedRequests": cached,
                "countryMap": [{"clientCountryName": c, "requests": n, "threats": 0} for c, n in (countries or {}).items()],
                "responseStatusMap": [{"edgeResponseStatus": int(s), "requests": n} for s, n in (statuses or {}).items()]},
    }


def zone_answer():
    days = [day((NOW.date() - timedelta(days=n)).isoformat(), visitors=10 if n > 7 else 20) for n in range(15, 0, -1)]
    days.append(day(NOW.date().isoformat(), visitors=7, page_views=9, requests=60,
                    statuses={"200": 50, "404": 6, "503": 4}, countries={"IL": 40, "US": 15, "DE": 5}, cached=15))
    return {
        "days": days,
        "errors": [{"count": 6, "dimensions": {"clientRequestPath": "/old", "edgeResponseStatus": 404}}],
        "events": [{"action": "block", "clientCountryName": "CN", "clientRequestPath": "/wp-login.php"}] * 3
                  + [{"action": "managed_challenge", "clientCountryName": "RU", "clientRequestPath": "/"}],
        "blocked": [{"clientIP": "203.0.113.66", "clientCountryName": "CN", "clientRequestPath": "/wp-login.php"}] * 3
                   + [{"clientIP": "203.0.113.67", "clientCountryName": "RU", "clientRequestPath": "/xmlrpc.php"}],
    }


def test_summary_of_today_and_the_weeks_before():
    got = api.summarise_insights(zone_answer(), NOW)
    assert got["date"] == "2026-10-15"
    assert (got["visitors"], got["page_views"], got["requests"]) == (7, 9, 60)
    # the last 7 whole days (20 a day) against the 7 before (10 a day)
    assert got["visitors_7d"] == 140 and got["visitors_change_7d_pct"] == 100.0
    assert got["visitors_30d"] == 8 * 10 + 7 * 20
    # noon: half an ordinary day (100 requests) would be 50; 60 is 120 %
    assert got["requests_vs_usual_pct"] == 120
    assert (got["errors_4xx"], got["errors_5xx"], got["error_ratio_pct"]) == (6, 4, 16.7)
    assert got["cache_ratio_pct"] == 25.0 and got["bandwidth_mb"] == 2.0
    assert got["countries"][0] == {"name": "IL", "count": 40} and len(got["countries"]) == 3
    assert got["error_paths_24h"] == [{"path": "/old", "status": 404, "count": 6}]
    assert got["security_events_24h"] == 4 and not got["security_events_capped"]
    assert got["security_by_action"] == [{"name": "block", "count": 3}, {"name": "managed_challenge", "count": 1}]
    assert got["security_top_paths"][0] == {"name": "/wp-login.php", "count": 3}
    assert len(got["daily"]) == 16


def test_blocked_requests_are_counted_by_address_country_and_path():
    got = api.summarise_insights(zone_answer(), NOW)
    assert got["blocked_requests_24h"] == 4 and got["blocked_ips_24h"] == 2 and not got["blocked_capped"]
    assert got["blocked_top_ips"] == [{"name": "203.0.113.66", "count": 3}, {"name": "203.0.113.67", "count": 1}]
    assert got["blocked_top_countries"][0] == {"name": "CN", "count": 3}
    assert got["blocked_top_paths"][0] == {"name": "/wp-login.php", "count": 3}
    full = api.summarise_insights({"blocked": [{"clientIP": "203.0.113.66"}] * api.SECURITY_EVENTS_LIMIT}, NOW)
    assert full["blocked_requests_24h"] == api.SECURITY_EVENTS_LIMIT and full["blocked_capped"]


def test_blocked_requests_are_read_apart_from_the_logged_visitors():
    """The Skip rule logs every visitor, so the 1,000 events of the day are mostly "skip": the blocked
    requests have a query of their own, filtered on the server."""
    with patch.object(api, "_graphql_zone", return_value={}) as graphql:
        api.fetch_insights({}, "0123456789abcdef0123456789abcdef", NOW)
    query = " ".join(graphql.call_args.args[1].split())
    assert 'blocked: firewallEventsAdaptive(limit: 1000, filter: {datetime_geq: "2026-10-14T12:00:00Z", ' \
           'datetime_lt: "2026-10-15T12:00:00Z", action: "block"})' in query


def test_a_quiet_zone_is_zeros_not_errors():
    got = api.summarise_insights({"days": [], "errors": [], "events": []}, NOW)
    assert got["visitors"] == 0 and got["requests"] == 0
    assert got["cache_ratio_pct"] is None and got["error_ratio_pct"] is None
    assert got["visitors_change_7d_pct"] is None and got["requests_vs_usual_pct"] is None
    assert got["countries"] == [] and got["security_events_24h"] == 0


def test_weak_settings_are_named():
    assert api.summarise_settings({"ssl": "full", "min_tls_version": "1.2", "always_use_https": "on"})["weak"] == []
    weak = api.summarise_settings({"ssl": "flexible", "min_tls_version": "1.0", "always_use_https": "off"})["weak"]
    assert weak == ["ssl", "min_tls_version", "always_use_https"]


def test_sections_carry_value_and_attributes():
    sections = insight_sections(insights(), None)
    assert sections["visitors"]["value"] == 42 and sections["visitors"]["attrs"]["visitors_7d"] == 300
    assert sections["countries"]["value"] == "IL" and sections["countries"]["attrs"]["countries"][1]["name"] == "US"
    assert sections["errors"]["value"] == 2 and sections["errors"]["attrs"]["errors_4xx"] == 7
    failed = insight_sections(None, "Cloudflare said no")
    assert all(s["value"] is None and s["error"] == "Cloudflare said no" for s in failed.values())


async def test_insight_sensors_and_their_pace(hass, config_dir, cf, make_entry, freezer):
    entry = make_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    states = {s.entity_id: s for s in hass.states.async_all("sensor")}

    def find(suffix):
        return next(s for eid, s in states.items() if eid.endswith(suffix))
    assert find("visitors_today").state == "42"
    assert find("visitors_today").attributes["visitors_change_7d_pct"] == 12.5
    assert find("top_country_today").state == "IL"
    assert find("ssl_mode").state == "full" and find("ssl_mode").attributes["weak"] == ["min_tls_version"]
    assert find("security_events_24h").attributes["security_top_paths"][0]["name"] == "/wp-login.php"
    assert find("blocked_requests_24h").state == "4"
    assert find("blocked_requests_24h").attributes["blocked_top_ips"][0] == {"name": "203.0.113.66", "count": 3}
    assert cf.insights.call_count == 1 and cf.settings.call_count == 1
    # the next cycles reuse them until INSIGHTS_EVERY has passed
    coordinator = coord(entry)
    await coordinator.async_refresh()
    assert cf.insights.call_count == 1
    freezer.tick(INSIGHTS_EVERY + timedelta(seconds=1))
    await coordinator.async_refresh()
    assert cf.insights.call_count == 2
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_refused_insight_marks_only_its_sensors(hass, config_dir, cf, make_entry):
    cf.insights.side_effect = api.CloudflareAuthError("not allowed")
    entry = make_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    states = {s.entity_id: s for s in hass.states.async_all("sensor")}
    visitors = next(s for eid, s in states.items() if eid.endswith("visitors_today"))
    assert visitors.state == "unknown" and visitors.attributes["error"] == "not allowed"
    traffic = next(s for eid, s in states.items() if eid.endswith("traffic_summary"))
    assert traffic.state == "1000"           # the rest of the cycle goes on; no new token is asked for
    assert not hass.config_entries.flow.async_progress()
    await hass.config_entries.async_unload(entry.entry_id)


def _sensor(hass, suffix):
    return next(s for s in hass.states.async_all("sensor") if s.entity_id.endswith(suffix))


async def test_a_failed_insight_read_keeps_the_last_values_and_is_retried_soon(
        hass, config_dir, cf, make_entry, freezer):
    entry = make_entry()                      # a cycle every 5 minutes: a failed read is retried after 10
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    coordinator = coord(entry)
    retry = 2 * coordinator.update_interval
    assert retry < INSIGHTS_EVERY
    assert _sensor(hass, "visitors_today").state == "42"

    cf.insights.side_effect = api.CloudflareApiError("HTTP 500")
    freezer.tick(INSIGHTS_EVERY + timedelta(seconds=1))
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert cf.insights.call_count == 2
    visitors = _sensor(hass, "visitors_today")
    assert visitors.state == "42" and visitors.attributes["error"] == "HTTP 500"   # the last values, and the error
    assert visitors.attributes["visitors_7d"] == 300
    assert "error" not in _sensor(hass, "ssl_mode").attributes                     # the other parts are untouched
    assert cf.settings.call_count == 2 and cf.web_analytics.call_count == 2

    # not read again before the retry delay
    freezer.tick(retry - timedelta(seconds=30))
    await coordinator.async_refresh()
    assert cf.insights.call_count == 2

    # after it (long before INSIGHTS_EVERY) Cloudflare answers: fresh values, no error; the parts that had not
    # failed are not read again early
    cf.insights.side_effect = None
    cf.insights.return_value = insights(visitors=57)
    freezer.tick(timedelta(seconds=31))
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert cf.insights.call_count == 3
    visitors = _sensor(hass, "visitors_today")
    assert visitors.state == "57" and "error" not in visitors.attributes
    assert cf.settings.call_count == 2 and cf.web_analytics.call_count == 2

    # and from then on at the usual pace again
    freezer.tick(retry + timedelta(seconds=1))
    await coordinator.async_refresh()
    assert cf.insights.call_count == 3
    await hass.config_entries.async_unload(entry.entry_id)


async def test_old_values_are_not_shown_for_a_read_that_keeps_failing(hass, config_dir, cf, make_entry, freezer):
    entry = make_entry()
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    coordinator = coord(entry)
    cf.insights.side_effect = api.CloudflareApiError("HTTP 500")
    freezer.tick(INSIGHTS_KEEP + timedelta(seconds=1))
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    visitors = _sensor(hass, "visitors_today")
    assert visitors.state == "unknown" and visitors.attributes["error"] == "HTTP 500"
    assert "visitors_7d" not in visitors.attributes
    await hass.config_entries.async_unload(entry.entry_id)


async def test_a_part_that_never_answered_is_asked_at_its_own_slow_pace(hass, config_dir, cf, make_entry, freezer):
    # e.g. Web Analytics with a token that lacks Account Analytics Read
    cf.web_analytics.side_effect = api.CloudflareAuthError("not allowed")
    entry = make_entry(scan_interval_minutes=1)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    coordinator = coord(entry)
    assert cf.web_analytics.call_count == 1 and cf.insights.call_count == 1
    assert _sensor(hass, "real_visits_today").state == "unknown"

    # the cycles of the next minutes do not ask again
    for _ in range(4):
        freezer.tick(timedelta(minutes=1))
        await coordinator.async_refresh()
    assert cf.web_analytics.call_count == 1

    # the first read after a failure comes after the retry delay, not after INSIGHTS_EVERY
    assert INSIGHTS_RETRY_NEVER < INSIGHTS_EVERY
    freezer.tick(INSIGHTS_RETRY_NEVER - timedelta(minutes=4) + timedelta(seconds=1))
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert cf.web_analytics.call_count == 2
    visits = _sensor(hass, "real_visits_today")
    assert visits.state == "unknown" and visits.attributes["error"] == "not allowed"
    # the zone's insights were read once and are unaffected
    assert cf.insights.call_count == 1 and cf.settings.call_count == 1
    visitors = _sensor(hass, "visitors_today")
    assert visitors.state == "42" and "error" not in visitors.attributes
    assert not hass.config_entries.flow.async_progress()   # still no new token asked for

    # once it answers, its sensors show the values
    cf.web_analytics.side_effect = None
    cf.web_analytics.return_value = web_analytics(visits=31)
    freezer.tick(INSIGHTS_RETRY_NEVER + timedelta(seconds=1))
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    visits = _sensor(hass, "real_visits_today")
    assert visits.state == "31" and "error" not in visits.attributes
    await hass.config_entries.async_unload(entry.entry_id)


# --- Web Analytics (v2.3): visits counted in real browsers ------------------------------------------------------------

def rum_day(date, visits, loads):
    return {"count": loads, "sum": {"visits": visits}, "dimensions": {"date": date}}


def test_web_analytics_summary():
    days = [rum_day((NOW.date() - timedelta(days=n)).isoformat(), 5, 12) for n in range(10, 0, -1)]
    days.append(rum_day(NOW.date().isoformat(), 3, 8))
    got = api.summarise_web_analytics({
        "days": days,
        "countries": [{"count": 6, "dimensions": {"countryName": "IL"}}, {"count": 2, "dimensions": {"countryName": "GB"}}],
        "devices": [{"count": 7, "dimensions": {"deviceType": "mobile"}}],
    }, NOW)
    assert (got["date"], got["real_visits"], got["real_page_views"]) == ("2026-10-15", 3, 8)
    assert (got["real_visits_7d"], got["real_visits_30d"]) == (35, 50)
    assert (got["real_page_views_7d"], got["real_page_views_30d"]) == (84, 120)
    assert got["real_countries"] == [{"name": "IL", "count": 6}, {"name": "GB", "count": 2}]
    assert got["real_devices"] == [{"name": "mobile", "count": 7}] and len(got["real_daily"]) == 11
    quiet = api.summarise_web_analytics({}, NOW)  # a site without Web Analytics: zeros, not errors
    assert quiet["real_visits"] == 0 and quiet["real_page_views"] == 0 and quiet["real_daily"] == []


def test_web_analytics_totals_win_over_the_days():
    # Cloudflare's days left today out (4 visits on its dashboard); the totals asked for on their own had them
    got = api.summarise_web_analytics({
        "days": [rum_day("2026-09-30", 10, 10)],
        "today": [{"count": 4, "sum": {"visits": 4}}],
        "week": [{"count": 9, "sum": {"visits": 7}}],
        "month": [{"count": 15, "sum": {"visits": 12}}],
    }, NOW)
    assert (got["real_visits"], got["real_page_views"]) == (4, 4)
    assert (got["real_visits_7d"], got["real_page_views_7d"]) == (7, 9)
    assert (got["real_visits_30d"], got["real_page_views_30d"]) == (12, 15)
    spans = api.summarise_web_analytics({
        "today": [], "week": [],
        "month_0": [{"count": 9, "sum": {"visits": 7}}], "month_1": [{"count": 6, "sum": {"visits": 5}}],
    }, NOW)
    assert (spans["real_visits_30d"], spans["real_page_views_30d"]) == (12, 15)
    empty = api.summarise_web_analytics({"today": [], "week": [], "month": []}, NOW)
    assert (empty["real_visits"], empty["real_visits_7d"], empty["real_page_views_30d"]) == (0, 0, 0)


def test_web_analytics_asks_the_account_for_one_hostname():
    with patch.object(api, "_graphql", return_value={}) as graphql:
        api.fetch_web_analytics({}, "a5d0228794f897cc5263439bc6008a74", "example.com", NOW)
    query = " ".join(graphql.call_args.args[1].split())
    assert graphql.call_args.args[2] == "accounts"
    assert 'accounts(filter: {accountTag: "a5d0228794f897cc5263439bc6008a74"})' in query
    assert 'rumPageloadEventsAdaptiveGroups(limit: 31, orderBy: [date_ASC], ' \
           'filter: {date_geq: "2026-09-15", requestHost: "example.com"})' in query
    assert 'today: rumPageloadEventsAdaptiveGroups(limit: 1, ' \
           'filter: {date_geq: "2026-10-15", requestHost: "example.com"})' in query
    assert 'week: rumPageloadEventsAdaptiveGroups(limit: 1, ' \
           'filter: {date_geq: "2026-10-08", date_lt: "2026-10-15", requestHost: "example.com"})' in query
    # the month in spans of at most a week: a long span misses the recent days
    assert 'month_0: rumPageloadEventsAdaptiveGroups(limit: 1, ' \
           'filter: {date_geq: "2026-10-08", date_lt: "2026-10-15", requestHost: "example.com"})' in query
    assert 'month_4: rumPageloadEventsAdaptiveGroups(limit: 1, ' \
           'filter: {date_geq: "2026-09-15", date_lt: "2026-09-17", requestHost: "example.com"})' in query
    assert "month_5" not in query and "month:" not in query


async def test_web_analytics_sensors_and_a_refusal(hass, config_dir, cf, make_entry):
    entry = make_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    states = {s.entity_id: s for s in hass.states.async_all("sensor")}
    visits = next(s for eid, s in states.items() if eid.endswith("real_visits_today"))
    views = next(s for eid, s in states.items() if eid.endswith("real_page_views_today"))
    assert visits.state == "30" and visits.attributes["real_devices"][0]["name"] == "mobile"
    assert views.state == "90" and views.attributes["real_page_views_7d"] == 500
    zone = coord(entry).zone
    assert cf.web_analytics.call_args.args[1:] == (zone["account_id"], zone["zone_name"])
    await hass.config_entries.async_unload(entry.entry_id)

    # a token without Account Analytics Read: only these two sensors say so
    cf.web_analytics.side_effect = api.CloudflareAuthError("not allowed")
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    states = {s.entity_id: s for s in hass.states.async_all("sensor")}
    visits = next(s for eid, s in states.items() if eid.endswith("real_visits_today"))
    assert visits.state == "unknown" and visits.attributes["error"] == "not allowed"
    assert next(s for eid, s in states.items() if eid.endswith("visitors_today")).state == "42"
    assert not hass.config_entries.flow.async_progress()
    await hass.config_entries.async_unload(entry.entry_id)
