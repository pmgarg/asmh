# OPS-311 (SEV-2): queue worker crashed after a long outage

During a 3-hour outage of the payments provider, the `settlement-worker` kept retrying with
`@retry(wait=wait_exponential(multiplier=0.5, max=60), stop=stop_never)`. After about 1,030 attempts every worker
process crashed with:

    OverflowError: int too large to convert to float
      File ".../tenacity/wait.py", in __call__
        result = self.multiplier * exp

A configuration with `exp_base=2.0` crashed earlier with `OverflowError: (34, 'Numerical result out of range')`.
Expected: the wait is capped at `max` (60 s) no matter how many attempts were made.
