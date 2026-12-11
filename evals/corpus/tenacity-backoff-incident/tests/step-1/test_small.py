import tenacity


class _State:
    def __init__(self, n):
        self.attempt_number = n


def test_small_attempts_unchanged():
    w = tenacity.wait_exponential(multiplier=0.5, max=60)
    assert [w(_State(n)) for n in range(1, 9)] == [0.5, 1, 2, 4, 8, 16, 32, 60]
    m = tenacity.wait_exponential(multiplier=1, min=3, max=10)
    assert [m(_State(n)) for n in (1, 2, 3, 4, 5)] == [3, 3, 4, 8, 10]
