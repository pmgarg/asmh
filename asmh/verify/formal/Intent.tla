------------------------------- MODULE Intent -------------------------------
\* S0.5.3 / FR-VR-30: side-effect intents (C02 outbox, exactly-once external effects). Written from the SRS; extends the
\* baseline model M4 with injectable faults. A crash before or after the external call leaves the outcome UNKNOWN.
EXTENDS Naturals
CONSTANTS MaxCrashes, Fault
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
BlindRetry == Fault = "blind_retry" /\ phase = "UNKNOWN" /\ phase' = "EXECUTING" /\ UNCHANGED <<intent, effects, crashes>>
CallWithoutIntent == Fault = "no_persist" /\ intent = "NONE" /\ effects' = effects + 1 /\ UNCHANGED <<intent, phase, crashes>>
Next == Persist \/ Claim \/ CallOk \/ CrashBefore \/ CrashAfter \/ ReconcilePresent \/ ReconcileAbsentRetry
        \/ BlindRetry \/ CallWithoutIntent
Spec == Init /\ [][Next]_vars
AtMostOnce == effects <= 1
NoEffectWithoutIntent == ~(intent = "NONE" /\ effects > 0)
=============================================================================
