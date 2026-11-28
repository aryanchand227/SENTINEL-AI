"""
SENTINEL AI — Intent Planner & Multi-Turn Context Resolver.

Extracts structured intent, entities, time ranges, and produces
validated Sentinel Query Specifications (SQS).
Implements multi-turn context merge rules per Section 9.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Literal, cast

from pydantic import BaseModel, ConfigDict, Field

from backend.app.query.sqs import (
    AggregationType,
    FilterOperator,
    QueryAggregation,
    QueryFilter,
    SentinelQuerySpec,
    TimeRange,
)


class InvestigationContext(BaseModel):
    """Preserved multi-turn investigation context."""

    model_config = ConfigDict(extra="forbid")

    prior_time_range: TimeRange | None = None
    target_accounts: list[str] = Field(default_factory=list)
    target_ips: list[str] = Field(default_factory=list)
    target_hosts: list[str] = Field(default_factory=list)
    prior_evidence_ids: list[str] = Field(default_factory=list)
    prior_spec: SentinelQuerySpec | None = None


class IntentPlanner:
    """
    Interprets natural language analyst inquiries into typed SQS.
    Resolves multi-turn references against prior investigation context.
    """

    def __init__(
        self,
        base_time: datetime | None = None,
        provider: str = "synthetic",
    ) -> None:
        self._provider: Literal["synthetic", "elasticsearch", "wazuh"] = (
            cast(Literal["synthetic", "elasticsearch", "wazuh"], provider)
            if provider in ("synthetic", "elasticsearch", "wazuh")
            else "synthetic"
        )
        if base_time is not None:
            self._base_time = base_time
        elif self._provider == "synthetic":
            # Reproducible clock aligned with synthetic scenario timestamps
            self._base_time = datetime(2026, 11, 16, 0, 0, 0, tzinfo=UTC)
        else:
            self._base_time = datetime.now(UTC)

    def plan_query(
        self,
        prompt: str,
        context: InvestigationContext | None = None,
    ) -> tuple[SentinelQuerySpec, str]:
        """
        Parse natural language prompt and return (SentinelQuerySpec, intent_summary).
        """
        lower = prompt.lower().strip()

        # Detect Time Window
        time_range = self._extract_time_range(lower, context)

        # Direct event ID lookup (preserve case for Elasticsearch _id values)
        ev_match = re.search(
            r"\b(?:security\s+)?event\s+(?:id\s+)?([A-Za-z0-9_-]{8,})\b",
            prompt,
        )
        if ev_match and any(ch.isdigit() or ch in "-_" for ch in ev_match.group(1)):
            event_id = ev_match.group(1)
            has_explicit_time = bool(re.search(r"last\s+\d+\s+(?:hour|day)|today", lower))
            event_window = (
                time_range
                if has_explicit_time
                else TimeRange(start=self._base_time - timedelta(days=7), end=self._base_time)
            )
            spec = SentinelQuerySpec(
                provider=self._provider,
                time_range=event_window,
                filters=[
                    QueryFilter(field="event.id", operator=FilterOperator.EQ, value=event_id)
                ],
                sort_field="@timestamp",
                sort_order="desc",
                page_size=25,
                intent=f"Investigate specific security event {event_id}",
            )
            return spec, f"Retrieving telemetry for event {event_id}"

        # Multi-turn follow-up: "Did any of those accounts log in successfully afterwards?"
        if ("those accounts" in lower or "any of them" in lower) and "success" in lower:
            accounts = context.target_accounts if context else []
            filters: list[QueryFilter] = [
                QueryFilter(
                    field="event.category", operator=FilterOperator.EQ, value="authentication"
                ),
                QueryFilter(field="event.outcome", operator=FilterOperator.EQ, value="success"),
            ]
            if accounts:
                if len(accounts) == 1:
                    filters.append(
                        QueryFilter(
                            field="user.name", operator=FilterOperator.EQ, value=accounts[0]
                        )
                    )
                else:
                    filters.append(
                        QueryFilter(field="user.name", operator=FilterOperator.IN, value=accounts)
                    )

            spec = SentinelQuerySpec(
                provider=self._provider,
                time_range=time_range,
                filters=filters,
                sort_field="@timestamp",
                sort_order="asc",
                page_size=100,
                intent="Follow-up: Check successful logins for suspect accounts",
            )
            return spec, "Checking for successful logins among targeted accounts"

        # Top IPs / source IP aggregation
        if "source ip" in lower or "top ip" in lower:
            ip_filters = (
                list(context.prior_spec.filters)
                if context and context.prior_spec
                else (
                    [
                        QueryFilter(
                            field="event.category",
                            operator=FilterOperator.EQ,
                            value="authentication",
                        ),
                        QueryFilter(
                            field="event.outcome",
                            operator=FilterOperator.EQ,
                            value="failure",
                        ),
                    ]
                    if "fail" in lower
                    else []
                )
            )
            spec = SentinelQuerySpec(
                provider=self._provider,
                time_range=time_range,
                filters=ip_filters,
                aggregations=[
                    QueryAggregation(type=AggregationType.TERMS, field="source.ip", size=10),
                ],
                sort_field="@timestamp",
                sort_order="desc",
                page_size=50,
                intent="Aggregate top source IPs for investigation scope",
            )
            return spec, "Aggregating top source IPs"

        # Category keyword mapping for single and multi-category ("OR") queries
        category_keywords: list[tuple[str, tuple[str, ...]]] = [
            (
                "authentication",
                ("login", "logon", "ssh", "authentication", "brute force", "credential spray"),
            ),
            ("process", ("powershell", "process", "script execution", "encoded command")),
            ("malware", ("malware", "trojan", "ransomware")),
            (
                "network",
                ("network", "port scan", "service discovery", "outbound", "https", "beaconing"),
            ),
            ("iam", ("iam", "credential manager", "group-membership")),
            ("file", ("file", "cryptographic", "key-file")),
        ]
        matched_categories = [
            cat
            for cat, keywords in category_keywords
            if any(kw in lower for kw in keywords)
        ]

        if len(matched_categories) > 1:
            spec = SentinelQuerySpec(
                provider=self._provider,
                time_range=time_range,
                filters=[
                    QueryFilter(
                        field="event.category",
                        operator=FilterOperator.IN,
                        value=matched_categories,
                    )
                ],
                aggregations=[
                    QueryAggregation(type=AggregationType.TERMS, field="event.category", size=10),
                ],
                sort_field="@timestamp",
                sort_order="desc",
                page_size=100,
                intent=f"Multi-category investigation ({', '.join(matched_categories)})",
            )
            return spec, f"Searching {', '.join(matched_categories)} telemetry"

        if matched_categories == ["authentication"]:
            auth_filters: list[QueryFilter] = [
                QueryFilter(
                    field="event.category", operator=FilterOperator.EQ, value="authentication"
                )
            ]
            auth_aggs: list[QueryAggregation] = [
                QueryAggregation(type=AggregationType.TERMS, field="user.name", size=10),
                QueryAggregation(type=AggregationType.TERMS, field="source.ip", size=5),
            ]
            is_failure = any(k in lower for k in ("failed", "failure", "brute", "spray"))
            is_success = not is_failure and ("success" in lower or "successful" in lower)
            if is_failure:
                auth_filters.append(
                    QueryFilter(field="event.outcome", operator=FilterOperator.EQ, value="failure")
                )
                auth_intent = (
                    "Search authentication failures and aggregate by account and source IP"
                )
                auth_summary = "Identifying failed authentication attempts and affected accounts"
            elif is_success:
                auth_filters.append(
                    QueryFilter(field="event.outcome", operator=FilterOperator.EQ, value="success")
                )
                auth_intent = "Search successful authentications and aggregate by account"
                auth_summary = "Retrieving successful authentication events"
            else:
                auth_intent = "Search authentication telemetry across accounts and sources"
                auth_summary = "Searching authentication telemetry"

            spec = SentinelQuerySpec(
                provider=self._provider,
                time_range=time_range,
                filters=auth_filters,
                aggregations=auth_aggs,
                sort_field="@timestamp",
                sort_order="desc",
                page_size=100,
                intent=auth_intent,
            )
            return spec, auth_summary

        if len(matched_categories) == 1:
            cat = matched_categories[0]
            spec = SentinelQuerySpec(
                provider=self._provider,
                time_range=time_range,
                filters=[
                    QueryFilter(field="event.category", operator=FilterOperator.EQ, value=cat),
                ],
                sort_field="@timestamp",
                sort_order="desc",
                page_size=50,
                intent=f"Retrieve {cat} security telemetry",
            )
            return spec, f"Searching {cat} telemetry"

        # Generic default query: all security alerts / events in time window
        spec = SentinelQuerySpec(
            provider=self._provider,
            time_range=time_range,
            filters=[],
            aggregations=[
                QueryAggregation(type=AggregationType.TERMS, field="event.category", size=10),
            ],
            sort_field="@timestamp",
            sort_order="desc",
            page_size=100,
            intent=f"General investigation query for: {prompt[:60]}",
        )
        return spec, "General event retrieval"

    def _extract_time_range(self, text: str, context: InvestigationContext | None) -> TimeRange:
        """Parse time expression from prompt or fall back to context / default 24h."""
        now = self._base_time

        # Check explicit hours
        hours_match = re.search(r"last\s+(\d+)\s+hour", text)
        if hours_match:
            hours = int(hours_match.group(1))
            return TimeRange(start=now - timedelta(hours=hours), end=now)

        # Check explicit days
        days_match = re.search(r"last\s+(\d+)\s+day", text)
        if days_match:
            days = int(days_match.group(1))
            return TimeRange(start=now - timedelta(days=days), end=now)

        # "Today"
        if "today" in text:
            start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
            return TimeRange(start=start_of_day, end=now)

        # Context inheritance (Section 9: unmentioned constraints remain unchanged)
        if context and context.prior_time_range:
            return context.prior_time_range

        # Product default: 24 hours
        return TimeRange(start=now - timedelta(hours=24), end=now)
