import time


class TokenBucket:
    def __init__(self, capacity, refill_per_second, clock=time.monotonic):
        if type(capacity) is not int or capacity <= 0:
            raise ValueError("capacity must be a positive int")
        if not isinstance(refill_per_second, (int, float)) or isinstance(refill_per_second, bool) \
                or refill_per_second < 0:
            raise ValueError("refill_per_second must be >= 0")
        self.capacity, self.rate, self._clock = capacity, float(refill_per_second), clock
        self._tokens, self._last = float(capacity), clock()

    def _refill(self):
        now = self._clock()
        self._tokens = min(float(self.capacity), self._tokens + (now - self._last) * self.rate)
        self._last = now

    def _check(self, cost):
        if type(cost) is not int or not 1 <= cost <= self.capacity:
            raise ValueError("cost must be an int between 1 and capacity")

    @property
    def tokens(self):
        self._refill()
        return self._tokens

    def allow(self, cost=1):
        self._check(cost)
        self._refill()
        if self._tokens >= cost:
            self._tokens -= cost
            return True
        return False

    def retry_after(self, cost=1):
        self._check(cost)
        self._refill()
        missing = cost - self._tokens
        if missing <= 0:
            return 0.0
        return float("inf") if self.rate == 0 else missing / self.rate
