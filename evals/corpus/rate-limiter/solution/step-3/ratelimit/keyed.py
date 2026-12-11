import time
from collections import OrderedDict

from ratelimit.bucket import TokenBucket


class KeyedLimiter:
    def __init__(self, capacity, refill_per_second, max_keys, clock=time.monotonic):
        if type(max_keys) is not int or max_keys <= 0:
            raise ValueError("max_keys must be a positive int")
        TokenBucket(capacity, refill_per_second, clock)          # validates the parameters
        self._args = (capacity, refill_per_second, clock)
        self._max = max_keys
        self._buckets = OrderedDict()

    def _bucket(self, key):
        b = self._buckets.get(key)
        if b is None:
            b = TokenBucket(*self._args)
            self._buckets[key] = b
            while len(self._buckets) > self._max:
                self._buckets.popitem(last=False)
        self._buckets.move_to_end(key)
        return b

    def __len__(self):
        return len(self._buckets)

    def _check_cost(self, cost):
        if type(cost) is not int or not 1 <= cost <= self._args[0]:
            raise ValueError("cost must be an int between 1 and capacity")

    def allow(self, key, cost=1):
        self._check_cost(cost)
        return self._bucket(key).allow(cost)

    def retry_after(self, key, cost=1):
        self._check_cost(cost)
        return self._bucket(key).retry_after(cost)

    def allow_all(self, keys, cost=1):
        distinct = list(dict.fromkeys(keys))
        if not distinct:
            raise ValueError("keys must not be empty")
        if len(distinct) > self._max:
            raise ValueError("more distinct keys than max_keys")
        self._check_cost(cost)
        buckets = [self._bucket(k) for k in distinct]
        if all(b.tokens >= cost for b in buckets):
            for b in buckets:
                b.allow(cost)
            return True
        return False

    def forget(self, key):
        self._buckets.pop(key, None)
