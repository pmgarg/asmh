import tenacity


class _State:
    def __init__(self, n):
        self.attempt_number = n


def test_small_attempts_unchanged():
    w = tenacity.wait_exponential(multiplier=0.5, max=60)
    assert [w(_State(n)) for n in range(1, 9)] == [0.5, 1, 2, 4, 8, 16, 32, 60]
    m = tenacity.wait_exponential(multiplier=1, min=3, max=10)
    assert [m(_State(n)) for n in (1, 2, 3, 4, 5)] == [3, 3, 4, 8, 10]
    slow = tenacity.wait_exponential(multiplier=1, max=60, exp_base=1.001)      # capped by its value, not by a number of attempts
    assert abs(slow(_State(1001)) - 1.001 ** 1000) < 1e-9 and slow(_State(5000)) == 60
