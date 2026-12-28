"""The numerical routines."""


def sqrt(x):
    """Newton's method."""
    if x < 0:
        raise ValueError("sqrt of a negative number")
    if x == 0:
        return 0.0
    guess, rounds = max(x, 1.0), 200
    for _ in range(rounds):
        better = 0.5 * (guess + x / guess)
        if abs(better - guess) <= 1e-15 * better:
            break
        guess = better
    return better


def mean(values):
    return sum(values) / len(values)
