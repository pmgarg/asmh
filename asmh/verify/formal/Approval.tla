------------------------------ MODULE Approval ------------------------------
\* S0.5.3 / FR-VR-30: approval binding (FR-POL separation of duties, approvals bound to a digest). Written from the SRS.
\* The author keeps editing the artifact while approvals are granted; release is decided and executed in two steps.
EXTENDS Naturals
CONSTANTS People, Author, MaxVersion, Fault
VARIABLES version, approvals, decided, released
vars == <<version, approvals, decided, released>>
None == 0                             \* versions start at 1
Init == version = 1 /\ approvals = {} /\ decided = None /\ released = None

Edit == version < MaxVersion /\ version' = version + 1 /\ UNCHANGED <<approvals, decided, released>>
Approve(p) == /\ (p # Author \/ Fault = "self_approval")
              /\ approvals' = approvals \cup {<<p, version>>} /\ UNCHANGED <<version, decided, released>>
Valid(v) == \E a \in approvals : (a[1] # Author \/ Fault = "self_approval") /\ (a[2] = v \/ Fault = "id_binding")
Decide == /\ released = None /\ decided = None /\ Valid(version)
          /\ decided' = version /\ UNCHANGED <<version, approvals, released>>
\* Execution ships the artifact as it is NOW and must recheck that it is still the approved version.
Execute == /\ decided # None /\ released = None
           /\ IF Fault = "no_recheck" \/ (decided = version /\ Valid(version))
              THEN released' = version /\ decided' = decided
              ELSE released' = None /\ decided' = None
           /\ UNCHANGED <<version, approvals>>
Next == Edit \/ Decide \/ Execute \/ \E p \in People : Approve(p)
Spec == Init /\ [][Next]_vars

\* What was shipped was approved, as shipped, by someone other than its author.
ShippedContentIndependentlyApproved ==
    released = None \/ \E p \in People \ {Author} : <<p, released>> \in approvals
=============================================================================
