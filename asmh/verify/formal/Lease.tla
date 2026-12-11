------------------------------- MODULE Lease -------------------------------
\* S0.5.3 / FR-VR-30: lease and fencing, written from the SRS (FR-CP fencing, C02 leases, C03.11), not from any kernel
\* code. Requests are SENT by workers and APPLIED later (in-flight messages, interrupted workers), so the decision and
\* the effect are separate steps. Ghost variable `lapsed` records every token whose authority has ended (revoked,
\* superseded or expired); it is maintained by the environment actions, not by the store's guard.
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS Workers, TTL, MaxClock, MaxToken, MaxSends, Fault
VARIABLES clock, token, holder, expiry, wtok, inflight, applied, lapsed, sends
vars == <<clock, token, holder, expiry, wtok, inflight, applied, lapsed, sends>>
None == "none"

Init == /\ clock = 0 /\ token = 0 /\ holder = None /\ expiry = 0
        /\ wtok = [w \in Workers |-> 0] /\ inflight = {} /\ applied = << >> /\ lapsed = {} /\ sends = 0

Tick == /\ clock < MaxClock /\ clock' = clock + 1
        /\ lapsed' = IF holder # None /\ clock' >= expiry THEN lapsed \cup {token} ELSE lapsed
        /\ UNCHANGED <<token, holder, expiry, wtok, inflight, applied, sends>>
Grant(w) == /\ token < MaxToken /\ (holder = None \/ clock >= expiry)
            /\ token' = token + 1 /\ holder' = w /\ expiry' = clock + TTL /\ wtok' = [wtok EXCEPT ![w] = token + 1]
            /\ lapsed' = lapsed \cup {token}
            /\ UNCHANGED <<clock, inflight, applied, sends>>
Revoke == /\ holder # None /\ token < MaxToken /\ token' = token + 1 /\ holder' = None
          /\ lapsed' = lapsed \cup {token} /\ UNCHANGED <<clock, expiry, wtok, inflight, applied, sends>>
Renew(w) == /\ wtok[w] = token /\ holder = w /\ (clock < expiry \/ Fault = "renew_after_expiry")
            /\ expiry' = clock + TTL /\ UNCHANGED <<clock, token, holder, wtok, inflight, applied, lapsed, sends>>
Live(w, t) == t = token /\ holder = w /\ clock < expiry
Send(w) == /\ wtok[w] > 0 /\ sends < MaxSends /\ sends' = sends + 1
           /\ inflight' = inflight \cup {<<w, wtok[w], Live(w, wtok[w])>>}
           /\ UNCHANGED <<clock, token, holder, expiry, wtok, applied, lapsed>>
Accept(r) == CASE Fault = "check_at_send" -> r[3]
             []   Fault = "no_expiry"     -> r[2] = token /\ holder = r[1]
             []   OTHER                   -> Live(r[1], r[2])
Apply(r) == /\ r \in inflight /\ Accept(r)
            /\ applied' = Append(applied, <<r[1], r[2], r[2] \in lapsed>>) /\ inflight' = inflight \ {r}
            /\ UNCHANGED <<clock, token, holder, expiry, wtok, lapsed, sends>>
Refuse(r) == /\ r \in inflight /\ ~Accept(r) /\ inflight' = inflight \ {r}
             /\ UNCHANGED <<clock, token, holder, expiry, wtok, applied, lapsed, sends>>

Next == Tick \/ Revoke \/ \E w \in Workers : Grant(w) \/ Renew(w) \/ Send(w)
        \/ \E r \in inflight : Apply(r) \/ Refuse(r)
Spec == Init /\ [][Next]_vars

\* No effect is applied under a token whose authority had already ended (independent of the store's guard).
NoEffectAfterAuthorityEnds == \A i \in 1..Len(applied) : ~applied[i][3]
\* Single writer: applied effects never go back to an older token.
TokensNeverGoBack == \A i, j \in 1..Len(applied) : i < j => applied[i][2] <= applied[j][2]
=============================================================================
