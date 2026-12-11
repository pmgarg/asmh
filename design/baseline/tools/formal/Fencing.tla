---------------------------- MODULE Fencing ----------------------------
\* ASMH draft.5, J08 / FR-VR-30, model M1 (written from the SRS fencing requirements, not from kernel code).
\* NOT RUN WITH TLC in this build: the TLA+ tools could not be downloaded in the build environment.
\* The same model is checked by tools/formal/check.py (m1), which is the source of the reported results.
EXTENDS Naturals
CONSTANTS Workers, TTL, MaxClock, MaxToken
VARIABLES clock, token, holder, expiry, wtok, bad
vars == <<clock, token, holder, expiry, wtok, bad>>
None == "none"

Init == clock = 0 /\ token = 0 /\ holder = None /\ expiry = 0 /\ wtok = [w \in Workers |-> 0] /\ bad = FALSE

Tick   == clock < MaxClock /\ clock' = clock + 1 /\ UNCHANGED <<token, holder, expiry, wtok, bad>>
Grant(w) == token < MaxToken /\ (holder = None \/ clock >= expiry)
            /\ token' = token + 1 /\ holder' = w /\ expiry' = clock + TTL /\ wtok' = [wtok EXCEPT ![w] = token + 1]
            /\ UNCHANGED <<clock, bad>>
Revoke == holder # None /\ token < MaxToken /\ token' = token + 1 /\ holder' = None /\ UNCHANGED <<clock, expiry, wtok, bad>>
Renew(w) == wtok[w] = token /\ holder = w /\ clock < expiry /\ expiry' = clock + TTL /\ UNCHANGED <<clock, token, holder, wtok, bad>>
\* Gate: the current token AND a live lease, checked in the same step as the effect.
Effect(w) == wtok[w] = token /\ holder = w /\ clock < expiry
             /\ bad' = (bad \/ ~(wtok[w] = token /\ holder = w /\ clock < expiry)) /\ UNCHANGED <<clock, token, holder, expiry, wtok>>

Next == Tick \/ Revoke \/ \E w \in Workers : Grant(w) \/ Renew(w) \/ Effect(w)
Spec == Init /\ [][Next]_vars

NoUnauthorisedEffect == ~bad
HolderHasCurrentToken == holder = None \/ wtok[holder] = token
=============================================================================
