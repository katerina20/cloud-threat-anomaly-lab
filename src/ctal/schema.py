from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


ALLOWED_ACTOR_TYPES = {"human", "service_account", "workload"}
ALLOWED_SENSITIVITY = {"low", "medium", "high", "critical"}
ALLOWED_RESULTS = {"success", "failure", "denied"}
ALLOWED_ENVIRONMENTS = {"development", "staging", "production"}


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    event_id: str
    timestamp: str
    actor_id: str
    actor_type: str
    source_ip: str
    source_region: str
    action: str
    resource_id: str
    resource_type: str
    resource_sensitivity: str
    result: str
    environment: str
    bytes_transferred: int = 0
    request_count_5m: int = 1
    auth_failures_15m: int = 0
    incident_id: str | None = None
    is_anomaly: bool = False
    scenario: str = "normal"

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not self.event_id.startswith("evt-"):
            raise ValueError("event_id must start with 'evt-'")
        try:
            parsed = datetime.fromisoformat(self.timestamp)
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        if self.actor_type not in ALLOWED_ACTOR_TYPES:
            raise ValueError(f"unsupported actor_type: {self.actor_type}")
        if self.resource_sensitivity not in ALLOWED_SENSITIVITY:
            raise ValueError(f"unsupported resource_sensitivity: {self.resource_sensitivity}")
        if self.result not in ALLOWED_RESULTS:
            raise ValueError(f"unsupported result: {self.result}")
        if self.environment not in ALLOWED_ENVIRONMENTS:
            raise ValueError(f"unsupported environment: {self.environment}")
        for field_name in ("bytes_transferred", "request_count_5m", "auth_failures_15m"):
            value = getattr(self, field_name)
            if value < 0:
                raise ValueError(f"{field_name} must be non-negative")
        if self.is_anomaly and self.scenario == "normal":
            raise ValueError("anomalous events must have a non-normal scenario")
        if not self.is_anomaly and self.scenario != "normal":
            raise ValueError("normal events must use scenario='normal'")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
