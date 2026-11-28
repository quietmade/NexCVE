import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar

from nexcve_api.ingestion.types import TransientAdapterError

T = TypeVar("T")


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay_seconds: float = 0.25
    max_delay_seconds: float = 5.0


def with_retries(
    operation: Callable[[], T],
    policy: RetryPolicy,
    sleep: Callable[[float], None] = time.sleep,
) -> T:
    last_error: Exception | None = None
    for attempt in range(1, policy.max_attempts + 1):
        try:
            return operation()
        except TransientAdapterError as exc:
            last_error = exc
            if attempt == policy.max_attempts:
                break
            sleep(min(policy.base_delay_seconds * (2 ** (attempt - 1)), policy.max_delay_seconds))
    assert last_error is not None
    raise last_error
