------------------------------ MODULE Approval ------------------------------
\* S0.5.3 / FR-VR-30: approval binding (FR-POL separation of duties, approvals bound to a digest) and revocation
\* (review 02 IR15: an approval revoked between authorisation and execution must stop the execution). Written from
\* the SRS. The author keeps editing the artifact while approvals are granted and revoked; release is decided and
\* executed in two steps.
EXTENDS Naturals
CONSTANTS People, Author, MaxVersion, Fault
VARIABLES version, approvals, decided, snapshot, released, shippedWith
vars == <<version, approvals, decided, snapshot, released, shippedWith>>
None == 0                             \* versions start at 1
Init == version = 1 /\ approvals = {} /\ decided = None /\ snapshot = {} /\ released = None /\ shippedWith = {}

Edit == version < MaxVersion /\ version' = version + 1 /\ UNCHANGED <<approvals, decided, snapshot, released, shippedWith>>
Approve(p) == /\ (p # Author \/ Fault = "self_approval")
              /\ approvals' = approvals \cup {<<p, version>>}
              /\ UNCHANGED <<version, decided, snapshot, released, shippedWith>>
\* A person withdraws every approval they gave (any time, also after the decision).
Revoke(p) == /\ \E a \in approvals : a[1] = p
             /\ approvals' = {a \in approvals : a[1] # p}
             /\ UNCHANGED <<version, decided, snapshot, released, shippedWith>>
ValidIn(S, v) == \E a \in S : (a[1] # Author \/ Fault = "self_approval") /\ (a[2] = v \/ Fault = "id_binding")
Valid(v) == ValidIn(approvals, v)
Decide == /\ released = None /\ decided = None /\ Valid(version)
          /\ decided' = version /\ snapshot' = approvals
          /\ UNCHANGED <<version, approvals, released, shippedWith>>
\* Execution ships the artifact as it is NOW and must recheck, against the CURRENT approvals, that it is still the
\* approved version. Fault ignore_revocation rechecks against the approvals seen at decision time instead.
Recheck == IF Fault = "ignore_revocation" THEN ValidIn(snapshot, version) ELSE Valid(version)
Execute == /\ decided # None /\ released = None
           /\ IF Fault = "no_recheck" \/ (decided = version /\ Recheck)
              THEN /\ released' = version /\ decided' = decided
                   \* ghost: the independent approvals that were really in force for the shipped version
                   /\ shippedWith' = {p \in People \ {Author} : <<p, version>> \in approvals}
              ELSE released' = None /\ decided' = None /\ UNCHANGED shippedWith
           /\ UNCHANGED <<version, approvals, snapshot>>
Next == Edit \/ Decide \/ Execute \/ \E p \in People : Approve(p) \/ Revoke(p)
Spec == Init /\ [][Next]_vars

\* What was shipped was, at the moment it shipped, approved as shipped by someone other than its author.
ShippedContentIndependentlyApproved == released = None \/ shippedWith # {}
=============================================================================
