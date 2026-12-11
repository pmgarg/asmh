------------------------------ MODULE Release ------------------------------
\* S0.5.3 / FR-VR-30: release promotion (C15 release pipeline, C16 incidents, rollback). Written from the SRS. Incidents
\* can flag a release at any time; promotion is decided and executed in two steps; rollback restores the previous release.
EXTENDS Naturals, FiniteSets
CONSTANTS Releases, Fault
VARIABLES verified, flagged, decided, serving, previous, badServe
vars == <<verified, flagged, decided, serving, previous, badServe>>
None == "none"
Init == verified = {} /\ flagged = {} /\ decided = None /\ serving = None /\ previous = None /\ badServe = FALSE

Verify(r) == verified' = verified \cup {r} /\ UNCHANGED <<flagged, decided, serving, previous, badServe>>
Flag(r) == flagged' = flagged \cup {r} /\ UNCHANGED <<verified, decided, serving, previous, badServe>>
Admissible(r) == r \notin flagged /\ (r \in verified \/ Fault = "unverified")
Decide(r) == decided = None /\ r # serving /\ Admissible(r) /\ decided' = r
             /\ UNCHANGED <<verified, flagged, serving, previous, badServe>>
\* Ghost `badServe` judges the release at the moment it starts serving, independent of when it was decided.
Serve(r) == /\ serving' = r /\ previous' = serving
            /\ badServe' = (badServe \/ r \notin verified \/ r \in flagged)
Execute == /\ decided # None
           /\ IF Fault \in {"no_recheck", "unverified"} \/ Admissible(decided) THEN Serve(decided) ELSE UNCHANGED <<serving, previous, badServe>>
           /\ decided' = None /\ UNCHANGED <<verified, flagged>>
Rollback == /\ previous # None /\ decided = None
            /\ (Fault = "rollback_unchecked" \/ Admissible(previous))
            /\ Serve(previous) /\ UNCHANGED <<verified, flagged, decided>>
Next == Execute \/ Rollback \/ \E r \in Releases : Verify(r) \/ Flag(r) \/ Decide(r)
Spec == Init /\ [][Next]_vars

\* A release starts serving only if it was verified and not flagged by an incident at that moment.
NeverServeUnverifiedOrFlagged == ~badServe
=============================================================================
