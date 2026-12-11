------------------------------- MODULE Merge -------------------------------
\* S0.5.3 / FR-VR-30: merge authorisation (C03.10 integration controller, FR-IN-01). Written from the SRS. The target
\* branch moves (other merges), CI verifies integrated trees (base, candidate), authorisation and execution are separate
\* steps, and the controller may crash after authorising and resume later. Git merges onto the CURRENT head.
EXTENDS Naturals
CONSTANTS Cands, MaxHead, Fault
VARIABLES head, tested, auth, merged, crashed
vars == <<head, tested, auth, merged, crashed>>
None == <<>>
Init == head = 0 /\ tested = {} /\ auth = None /\ merged = {} /\ crashed = FALSE

Other == head < MaxHead /\ head' = head + 1 /\ UNCHANGED <<tested, auth, merged, crashed>>
Done(c) == \E m \in merged : m[2] = c
Verify(c) == ~Done(c) /\ tested' = tested \cup {<<head, c>>} /\ UNCHANGED <<head, auth, merged, crashed>>
Authorise(c) == /\ ~Done(c) /\ auth = None /\ ~crashed
                /\ (<<head, c>> \in tested \/ (Fault = "branch_only" /\ \E t \in tested : t[2] = c))
                /\ auth' = <<head, c>> /\ UNCHANGED <<head, tested, merged, crashed>>
Crash == auth # None /\ ~crashed /\ crashed' = TRUE /\ UNCHANGED <<head, tested, auth, merged>>
Resume == crashed /\ crashed' = FALSE /\ UNCHANGED <<head, tested, auth, merged>>
Execute == /\ auth # None /\ ~crashed /\ head < MaxHead
           /\ IF Fault = "no_recheck" \/ auth[1] = head
              THEN merged' = merged \cup {<<head, auth[2]>>} /\ head' = head + 1
              ELSE UNCHANGED <<merged, head>>
           /\ auth' = None /\ UNCHANGED <<tested, crashed>>
Next == Other \/ Crash \/ Resume \/ Execute \/ \E c \in Cands : Verify(c) \/ Authorise(c)
Spec == Init /\ [][Next]_vars

\* Every tree that reached the branch (the head it was merged onto, the candidate) is a tree CI verified.
OnlyTestedTreesMerged == \A m \in merged : m \in tested
=============================================================================
