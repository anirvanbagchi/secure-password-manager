from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager


class RateLimiter:
    def __init__(
        self,
        capacity: int,
        period: float,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if capacity < 1 or period <= 0 or max_keys < 1:
            raise ValueError("capacity, period and max_keys must be positive")
        self.capacity = float(capacity)
        self.rate = capacity / period
        self.max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def hit(self, key: str) -> float:
        now = self._clock()
        with self._lock:
            tokens, stamp = self._buckets.pop(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + max(0.0, now - stamp) * self.rate)
            if tokens >= 1.0:
                tokens -= 1.0
                wait = 0.0
            else:
                wait = (1.0 - tokens) / self.rate
            self._buckets[key] = (tokens, now)
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
            return wait

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


class ConcurrencyGate:
    def __init__(self, slots: int, timeout: float) -> None:
        if slots < 1 or timeout < 0:
            raise ValueError("slots must be positive and timeout non-negative")
        self.slots = slots
        self.timeout = timeout
        self._semaphore = threading.BoundedSemaphore(slots)

    @contextmanager
    def slot(self) -> Iterator[bool]:
        acquired = self._semaphore.acquire(timeout=self.timeout)
        try:
            yield acquired
        finally:
            if acquired:
                self._semaphore.release()


def client_key(peer: str | None, headers: Mapping[str, str], header_name: str = "") -> str:
    candidates = []
    if header_name:
        candidates.append(headers.get(header_name, ""))
    candidates.append(peer or "")
    for raw in candidates:
        try:
            address = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped is not None:
                return str(address.ipv4_mapped)
            return str(ipaddress.IPv6Network(f"{address}/64", strict=False))
        return str(address)
    return "unknown"
