---------------------------- MODULE Intent ----------------------------
\* ASMH draft.5, J08 / FR-VR-30, model M4: persisted intent, UNKNOWN after crash, reconcile before retry.
\* NOT RUN WITH TLC in this build (see Fencing.tla). Checked by tools/formal/check.py (m4).
EXTENDS Naturals
CONSTANTS MaxCrashes
VARIABLES intent, phase, effects, crashes
vars == <<intent, phase, effects, crashes>>
Init == intent = "NONE" /\ phase = "IDLE" /\ effects = 0 /\ crashes = 0
Persist == intent = "NONE" /\ intent' = "PENDING" /\ UNCHANGED <<phase, effects, crashes>>
Claim == intent = "PENDING" /\ phase = "IDLE" /\ phase' = "EXECUTING" /\ UNCHANGED <<intent, effects, crashes>>
CallOk == phase = "EXECUTING" /\ intent' = "CONFIRMED" /\ phase' = "DONE" /\ effects' = effects + 1 /\ UNCHANGED crashes
CrashBefore == phase = "EXECUTING" /\ crashes < MaxCrashes /\ phase' = "UNKNOWN" /\ crashes' = crashes + 1 /\ UNCHANGED <<intent, effects>>
CrashAfter == phase = "EXECUTING" /\ crashes < MaxCrashes /\ phase' = "UNKNOWN" /\ effects' = effects + 1 /\ crashes' = crashes + 1 /\ UNCHANGED intent
ReconcilePresent == phase = "UNKNOWN" /\ effects >= 1 /\ intent' = "CONFIRMED" /\ phase' = "DONE" /\ UNCHANGED <<effects, crashes>>
ReconcileAbsentRetry == phase = "UNKNOWN" /\ effects = 0 /\ phase' = "EXECUTING" /\ UNCHANGED <<intent, effects, crashes>>
Next == Persist \/ Claim \/ CallOk \/ CrashBefore \/ CrashAfter \/ ReconcilePresent \/ ReconcileAbsentRetry
Spec == Init /\ [][Next]_vars
AtMostOnce == effects <= 1
NoEffectWithoutIntent == ~(intent = "NONE" /\ effects > 0)
=============================================================================
