"""ASMH reference implementation of the draft.3 contracts (executable contract simulation, not the product runtime).
semantic.py  trusted semantic rules SR-00..SR-23 (semantic-rules.yaml)
kernel.py    reference control plane: state machines with guard predicates, proposals, effects, intents
scenario.py  end-to-end lifecycle scenario and negative variants
Tests that use this package are SIMULATION tests: they prove the contracts are consistent and reachable, not that a
runtime implementation behaves correctly. Runtime tests are the acceptance tests run against the real harness."""
