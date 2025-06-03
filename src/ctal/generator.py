from __future__ import annotations

import ipaddress
import json
import random
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from .schema import SecurityEvent


REGIONS = ("us-west", "us-east", "eu-west", "ap-southeast")
ENVIRONMENTS = ("development", "staging", "production")

NORMAL_ACTIONS = {
    "human": (
        ("auth.login", "identity", "medium"),
        ("storage.object.read", "storage", "medium"),
        ("compute.instance.describe", "compute", "low"),
        ("kubernetes.pod.list", "kubernetes", "low"),
        ("iam.role.read", "identity", "high"),
    ),
    "service_account": (
        ("storage.object.read", "storage", "medium"),
        ("storage.object.write", "storage", "medium"),
        ("secrets.read", "secret", "critical"),
        ("compute.instance.describe", "compute", "low"),
        ("kubernetes.pod.list", "kubernetes", "low"),
    ),
}

RESOURCE_IDS = {
    "identity": (
        "identity/user-directory",
        "identity/role/developer",
        "identity/role/read-only",
    ),
    "storage": (
        "bucket/dev-artifacts",
        "bucket/staging-exports",
        "bucket/prod-reports",
    ),
    "compute": (
        "instance/dev-api-01",
        "instance/staging-worker-02",
        "instance/prod-api-03",
    ),
    "kubernetes": (
        "cluster/dev/pod/api",
        "cluster/staging/pod/worker",
        "cluster/prod/pod/payments",
    ),
    "secret": (
        "secret/dev/api-token",
        "secret/staging/service-token",
        "secret/prod/database-password",
    ),
}


@dataclass(frozen=True, slots=True)
class ActorProfile:
    actor_id: str
    actor_type: str
    home_region: str
    workday_start: int
    workday_end: int
    normal_environment: str
    normal_ip: str


def _event_id() -> str:
    return f"evt-{uuid.uuid4()}"


def _incident_id() -> str:
    return f"inc-{uuid.uuid4()}"


def _documentation_ip(network: str, host: int) -> str:
    net = ipaddress.ip_network(network)
    return str(net.network_address + host)


def build_profiles(user_count: int, rng: random.Random) -> list[ActorProfile]:
    if user_count < 3:
        raise ValueError("user_count must be at least 3")

    profiles: list[ActorProfile] = []
    service_count = max(1, user_count // 5)

    for index in range(1, user_count + 1):
        is_service = index <= service_count
        actor_type = "service_account" if is_service else "human"
        actor_id = f"service-account-{index:03d}" if is_service else f"user-{index:03d}"
        home_region = rng.choice(REGIONS)
        normal_environment = (
            rng.choice(("staging", "production"))
            if is_service
            else rng.choice(ENVIRONMENTS)
        )
        workday_start = 0 if is_service else rng.choice((7, 8, 9))
        workday_end = 23 if is_service else rng.choice((16, 17, 18))
        network = "192.0.2.0/24" if is_service else "198.51.100.0/24"
        normal_ip = _documentation_ip(network, (index % 200) + 10)

        profiles.append(
            ActorProfile(
                actor_id=actor_id,
                actor_type=actor_type,
                home_region=home_region,
                workday_start=workday_start,
                workday_end=workday_end,
                normal_environment=normal_environment,
                normal_ip=normal_ip,
            )
        )

    return profiles


def _resource_for(
    resource_type: str,
    environment: str,
    rng: random.Random,
) -> str:
    candidates = RESOURCE_IDS[resource_type]
    matching = [item for item in candidates if f"/{environment[:4]}" in item]
    return rng.choice(matching or candidates)


def generate_normal_events(
    profiles: list[ActorProfile],
    start: datetime,
    days: int,
    rng: random.Random,
) -> list[SecurityEvent]:
    events: list[SecurityEvent] = []

    for day_offset in range(days):
        day = start + timedelta(days=day_offset)

        for profile in profiles:
            daily_count = rng.randint(3, 7) if profile.actor_type == "human" else rng.randint(6, 12)

            for _ in range(daily_count):
                action, resource_type, sensitivity = rng.choice(NORMAL_ACTIONS[profile.actor_type])
                hour = rng.randint(profile.workday_start, profile.workday_end)
                minute = rng.randint(0, 59)
                second = rng.randint(0, 59)
                timestamp = day.replace(hour=hour, minute=minute, second=second)

                environment = profile.normal_environment
                result = rng.choices(
                    population=("success", "failure", "denied"),
                    weights=(95, 3, 2),
                    k=1,
                )[0]

                bytes_transferred = 0
                if action.startswith("storage.object"):
                    bytes_transferred = rng.randint(20_000, 8_000_000)

                event = SecurityEvent(
                    event_id=_event_id(),
                    timestamp=timestamp.isoformat(),
                    actor_id=profile.actor_id,
                    actor_type=profile.actor_type,
                    source_ip=profile.normal_ip,
                    source_region=profile.home_region,
                    action=action,
                    resource_id=_resource_for(resource_type, environment, rng),
                    resource_type=resource_type,
                    resource_sensitivity=sensitivity,
                    result=result,
                    environment=environment,
                    bytes_transferred=bytes_transferred,
                    request_count_5m=rng.randint(1, 12),
                    auth_failures_15m=1 if result == "failure" and action == "auth.login" else 0,
                )
                events.append(event)

    return events


def inject_scenarios(
    events: list[SecurityEvent],
    profiles: list[ActorProfile],
    start: datetime,
    days: int,
    rng: random.Random,
) -> list[SecurityEvent]:
    end = start + timedelta(days=max(days - 1, 0), hours=23)
    humans = [p for p in profiles if p.actor_type == "human"]
    services = [p for p in profiles if p.actor_type == "service_account"]

    def at_fraction(fraction: float, hour: int, minute: int = 0) -> datetime:
        day_offset = min(days - 1, max(0, int((days - 1) * fraction)))
        return start + timedelta(days=day_offset, hours=hour, minutes=minute)

    # 1. New region and unseen IP
    actor = rng.choice(humans)
    incident = _incident_id()
    new_region = rng.choice([r for r in REGIONS if r != actor.home_region])
    events.append(
        SecurityEvent(
            event_id=_event_id(),
            timestamp=at_fraction(0.20, 2, 15).isoformat(),
            actor_id=actor.actor_id,
            actor_type=actor.actor_type,
            source_ip="203.0.113.41",
            source_region=new_region,
            action="auth.login",
            resource_id="identity/cloud-console",
            resource_type="identity",
            resource_sensitivity="high",
            result="success",
            environment="production",
            request_count_5m=2,
            incident_id=incident,
            is_anomaly=True,
            scenario="new_region_login",
        )
    )

    # 2. Failed authentication followed by success
    actor = rng.choice(humans)
    incident = _incident_id()
    base = at_fraction(0.35, 3, 5)
    for index in range(5):
        events.append(
            SecurityEvent(
                event_id=_event_id(),
                timestamp=(base + timedelta(minutes=index)).isoformat(),
                actor_id=actor.actor_id,
                actor_type=actor.actor_type,
                source_ip="203.0.113.88",
                source_region=rng.choice([r for r in REGIONS if r != actor.home_region]),
                action="auth.login",
                resource_id="identity/cloud-console",
                resource_type="identity",
                resource_sensitivity="high",
                result="failure",
                environment="production",
                request_count_5m=index + 1,
                auth_failures_15m=index + 1,
                incident_id=incident,
                is_anomaly=True,
                scenario="failed_then_success",
            )
        )
    events.append(
        SecurityEvent(
            event_id=_event_id(),
            timestamp=(base + timedelta(minutes=6)).isoformat(),
            actor_id=actor.actor_id,
            actor_type=actor.actor_type,
            source_ip="203.0.113.88",
            source_region=rng.choice([r for r in REGIONS if r != actor.home_region]),
            action="auth.login",
            resource_id="identity/cloud-console",
            resource_type="identity",
            resource_sensitivity="high",
            result="success",
            environment="production",
            request_count_5m=6,
            auth_failures_15m=5,
            incident_id=incident,
            is_anomaly=True,
            scenario="failed_then_success",
        )
    )

    # 3. Privilege escalation
    actor = rng.choice(humans)
    incident = _incident_id()
    events.append(
        SecurityEvent(
            event_id=_event_id(),
            timestamp=at_fraction(0.50, 1, 40).isoformat(),
            actor_id=actor.actor_id,
            actor_type=actor.actor_type,
            source_ip="203.0.113.115",
            source_region=actor.home_region,
            action="iam.role.update",
            resource_id="identity/role/global-admin",
            resource_type="identity",
            resource_sensitivity="critical",
            result="success",
            environment="production",
            request_count_5m=4,
            incident_id=incident,
            is_anomaly=True,
            scenario="privilege_escalation",
        )
    )

    # 4. Unexpected secret access
    actor = rng.choice(humans)
    incident = _incident_id()
    events.append(
        SecurityEvent(
            event_id=_event_id(),
            timestamp=at_fraction(0.62, 22, 10).isoformat(),
            actor_id=actor.actor_id,
            actor_type=actor.actor_type,
            source_ip=actor.normal_ip,
            source_region=actor.home_region,
            action="secrets.read",
            resource_id="secret/prod/database-password",
            resource_type="secret",
            resource_sensitivity="critical",
            result="success",
            environment="production",
            request_count_5m=2,
            incident_id=incident,
            is_anomaly=True,
            scenario="unexpected_secret_access",
        )
    )

    # 5. Bulk download
    actor = rng.choice(humans)
    incident = _incident_id()
    base = at_fraction(0.75, 23, 0)
    for index in range(4):
        events.append(
            SecurityEvent(
                event_id=_event_id(),
                timestamp=(base + timedelta(minutes=index * 2)).isoformat(),
                actor_id=actor.actor_id,
                actor_type=actor.actor_type,
                source_ip="203.0.113.144",
                source_region=rng.choice([r for r in REGIONS if r != actor.home_region]),
                action="storage.object.download",
                resource_id="bucket/prod-customer-exports",
                resource_type="storage",
                resource_sensitivity="critical",
                result="success",
                environment="production",
                bytes_transferred=1_500_000_000 + (index * 250_000_000),
                request_count_5m=180 + (index * 110),
                incident_id=incident,
                is_anomaly=True,
                scenario="bulk_data_download",
            )
        )

    # 6. Privileged Kubernetes execution
    actor = rng.choice(services)
    incident = _incident_id()
    events.append(
        SecurityEvent(
            event_id=_event_id(),
            timestamp=at_fraction(0.88, 4, 20).isoformat(),
            actor_id=actor.actor_id,
            actor_type=actor.actor_type,
            source_ip="203.0.113.199",
            source_region=rng.choice([r for r in REGIONS if r != actor.home_region]),
            action="kubernetes.pod.exec",
            resource_id="cluster/prod/pod/payments",
            resource_type="kubernetes",
            resource_sensitivity="critical",
            result="success",
            environment="production",
            request_count_5m=45,
            incident_id=incident,
            is_anomaly=True,
            scenario="privileged_kubernetes_exec",
        )
    )

    return events


def generate_dataset(
    user_count: int = 25,
    days: int = 7,
    seed: int = 42,
    start: datetime | None = None,
    include_scenarios: bool = True,
) -> list[SecurityEvent]:
    """Generate a synthetic dataset, optionally without injected attacks.

    With ``include_scenarios=False`` no attack scenarios are injected: every
    event is normal activity (``is_anomaly=False``, ``scenario="normal"``, no
    ``incident_id``). Ordinary failed and denied results still occur, because
    they are part of normal activity. The normal events themselves are
    identical to the default run for the same seed — scenario injection only
    ever appends events.
    """
    if days < 1:
        raise ValueError("days must be at least 1")
    rng = random.Random(seed)
    start = start or datetime(2026, 1, 1, tzinfo=timezone.utc)
    if start.tzinfo is None:
        raise ValueError("start must include a timezone")

    profiles = build_profiles(user_count, rng)
    events = generate_normal_events(profiles, start, days, rng)
    if include_scenarios:
        events = inject_scenarios(events, profiles, start, days, rng)
    # Stable timestamp-only sort: events sharing a timestamp keep their
    # generation order, so arbitrary UUIDs never control output order.
    events.sort(key=lambda event: event.timestamp)
    return events


def write_jsonl(events: Iterable[SecurityEvent], output_path: Path) -> dict[str, object]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    event_list = list(events)

    # newline="" preserves the explicit "\n" on Windows so datasets hash
    # identically across platforms.
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        for event in event_list:
            handle.write(json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")

    scenario_counts: dict[str, int] = {}
    for event in event_list:
        scenario_counts[event.scenario] = scenario_counts.get(event.scenario, 0) + 1

    summary = {
        "event_count": len(event_list),
        "anomaly_count": sum(1 for event in event_list if event.is_anomaly),
        "normal_count": sum(1 for event in event_list if not event.is_anomaly),
        "scenario_counts": dict(sorted(scenario_counts.items())),
    }

    summary_path = output_path.with_name(f"{output_path.stem}-summary.json")
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return summary
