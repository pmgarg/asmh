"""The matrix exponential by scaling and squaring; the scaling is chosen from norms of powers of A. Plain lists of floats."""
import math

PADE = {3: [120.0, 60.0, 12.0, 1.0], 5: [30240.0, 15120.0, 3360.0, 420.0, 30.0, 1.0],
        7: [17297280.0, 8648640.0, 1995840.0, 277200.0, 25200.0, 1512.0, 56.0, 1.0],
        9: [17643225600.0, 8821612800.0, 2075673600.0, 302702400.0, 30270240.0, 2162160.0, 110880.0, 3960.0, 90.0, 1.0],
        13: [64764752532480000.0, 32382376266240000.0, 7771770303897600.0, 1187353796428800.0, 129060195264000.0, 10559470521600.0, 670442572800.0,
             33522128640.0, 1323241920.0, 40840800.0, 960960.0, 16380.0, 182.0, 1.0]}
THETA = {3: 1.495585217958292e-2, 5: 2.539398330063230e-1, 7: 9.504178996162932e-1, 9: 2.097847961257068, 13: 4.25}


def mul(a, b):
    cols = list(zip(*b))
    return [[math.fsum(x * y for x, y in zip(row, col)) for col in cols] for row in a]


def norm1(a):
    return max(math.fsum(abs(x) for x in col) for col in zip(*a))


def scaled(a, c):
    return [[x * c for x in row] for row in a]


def solve(a, b):
    """X with a X = b, by elimination with row exchanges."""
    n = len(a)
    m = [list(r) + list(s) for r, s in zip(a, b)]
    for i in range(n):
        p = max(range(i, n), key=lambda k: abs(m[k][i]))
        m[i], m[p] = m[p], m[i]
        for k in range(i + 1, n):
            f = m[k][i] / m[i][i]
            if f:
                m[k] = [x - f * y for x, y in zip(m[k], m[i])]
    x = [None] * n
    for i in reversed(range(n)):
        x[i] = [(m[i][n + c] - math.fsum(m[i][k] * x[k][c] for k in range(i + 1, n))) / m[i][i] for c in range(n)]
    return x


def pade(a, m):
    n, b = len(a), PADE[m]
    even = [[[float(i == j) for j in range(n)] for i in range(n)]]
    a2 = mul(a, a)
    for _ in range(m // 2):
        even.append(mul(even[-1], a2))
    add = lambda c: [[math.fsum(c[k] * even[k][i][j] for k in range(m // 2 + 1)) for j in range(n)] for i in range(n)]
    v = add(b[0::2])
    u = mul(a, add(b[1::2]))
    return solve([[y - x for x, y in zip(p, q)] for p, q in zip(u, v)], [[y + x for x, y in zip(p, q)] for p, q in zip(u, v)])


def extra(a, m):
    """Further scalings that the rounding error of degree m asks for."""
    size = norm1(a)
    if size == 0:
        return 0
    rows = [[abs(x) for x in r] for r in a]
    v = [1.0] * len(a)
    for _ in range(2 * m + 1):
        v = [math.fsum(rows[i][j] * v[i] for i in range(len(a))) for j in range(len(a))]
    alpha = max(v) / size / (math.comb(2 * m, m) * float(math.factorial(2 * m + 1)))
    return max(0, math.ceil(math.log2(alpha / 2.0 ** -53) / (2 * m))) if alpha else 0


def expm(a):
    a = [[float(x) for x in row] for row in a]
    a2 = mul(a, a)
    a4 = mul(a2, a2)
    a6 = mul(a4, a2)
    d4, d6 = norm1(a4) ** (1 / 4), norm1(a6) ** (1 / 6)
    for m in (3, 5):
        if max(d4, d6) <= THETA[m] and extra(a, m) == 0:
            return pade(a, m)
    d8, d10 = norm1(mul(a4, a4)) ** (1 / 8), norm1(mul(a4, a6)) ** (1 / 10)
    for m in (7, 9):
        if max(d6, d8) <= THETA[m] and extra(a, m) == 0:
            return pade(a, m)
    eta = min(max(d6, d8), max(d8, d10))
    s = max(0, math.ceil(math.log2(eta / THETA[13]))) if eta else 0
    s += extra(scaled(a, 2.0 ** -s), 13)
    x = pade(scaled(a, 2.0 ** -s), 13)
    for _ in range(s):
        x = mul(x, x)
    return x
