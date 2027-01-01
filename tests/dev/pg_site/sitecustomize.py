"""On PYTHONPATH of the child processes of a test run with ASMH_TEST_STORE=postgres: a crash test's child opens the same database as its
parent (tests/dev/pg_support.py)."""
import os
import sys

if os.environ.get("ASMH_TEST_STORE") == "postgres":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
    try:
        from tests.dev.pg_support import use_everywhere
    except ImportError:                        # another Python, without the product's packages: it opens no store
        pass
    else:
        use_everywhere()
    del sys.path[0]
