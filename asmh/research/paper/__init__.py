"""C09.12 level 3: paper to code (phase 5: S5.2.3, S5.3.4, S5.4.2; ReproAgent, P20 sections 3.1 to 3.4).

contract.py   the paper contract: chunks, plan checks, the controller's freeze, what people are asked
generate.py   what the author of each file gets, and the check of the provenance they state
observe.py    what the controller reads itself in a candidate: imports and declared surfaces
repair.py     candidates, reviews, runtime checks and repair tickets, step by step
stage.py      all of it on a control plane: one round for a project, its approvals, and what a level 3 decision reads

Other modules reach it through asmh.research.api. Every service refuses while the runtime phase is below 5.
"""
from __future__ import annotations

from asmh.research.paper.contract import PaperContracts, chunk_paper
from asmh.research.paper.generate import generate_files, generation_input
from asmh.research.paper.repair import PaperBuilds, Step, validate_and_repair
from asmh.research.paper.stage import PaperStage

__all__ = ["PaperBuilds", "PaperContracts", "PaperStage", "Step", "chunk_paper", "generate_files", "generation_input", "validate_and_repair"]
