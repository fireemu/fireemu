-------------------------- MODULE FsWebChannelBody --------------------------
(* HTTP/1 oversized Content-Length bodies on the Firestore WebChannel transport.
 * The symbolic form limit is one byte and the drain cap is three bytes.
 * Only a fully received oversized form of known mode can end a strict Write session.
 * Readiness and timeout are separate abstract transitions. *)
EXTENDS Naturals

CONSTANTS EndAtHead, RefuseDeclaredCap
VARIABLES phase, strict, expect, declared, received, continued, session, reply
vars == <<phase, strict, expect, declared, received, continued, session, reply>>

FormLimit == 1
DrainCap == 3
NeedMore(n, total) == n < total /\ n <= DrainCap

Init ==
  /\ phase = "idle"
  /\ strict = FALSE
  /\ expect = FALSE
  /\ declared = 0
  /\ received = 0
  /\ continued = FALSE
  /\ session = TRUE
  /\ reply = "none"

Head ==
  /\ phase = "idle"
  /\ \E profile \in BOOLEAN, requested \in BOOLEAN, total \in (FormLimit + 1)..(DrainCap + 2) :
     \E initial \in 0..total :
       /\ strict' = profile
       /\ expect' = requested
       /\ declared' = total
       /\ received' = initial
       /\ LET wait == NeedMore(initial, total) /\ ~(RefuseDeclaredCap /\ total > DrainCap)
          IN /\ phase' = IF wait THEN "draining" ELSE "done"
             /\ continued' = wait /\ requested
             /\ reply' = IF wait THEN "none" ELSE "oversized"
             /\ session' = ~(profile /\ (EndAtHead \/ initial = total))

Read ==
  /\ phase = "draining"
  /\ \E count \in (received + 1)..declared :
       /\ received' = count
       /\ LET wait == NeedMore(count, declared)
          IN /\ phase' = IF wait THEN "draining" ELSE "done"
             /\ reply' = IF wait THEN "none" ELSE "oversized"
             /\ session' = session /\ (count < declared \/ ~strict)
  /\ UNCHANGED <<strict, expect, declared, continued>>

Expire ==
  /\ phase = "draining"
  /\ phase' = "done"
  /\ reply' = "timeout"
  /\ UNCHANGED <<strict, expect, declared, received, continued, session>>

PeerFailure ==
  /\ phase = "draining"
  /\ phase' = "done"
  /\ reply' = "interrupted"
  /\ UNCHANGED <<strict, expect, declared, received, continued, session>>

Close ==
  /\ phase = "draining"
  /\ phase' = "closed"
  /\ UNCHANGED <<strict, expect, declared, received, continued, session, reply>>

Next == Head \/ Read \/ Expire \/ PeerFailure \/ Close \/ (phase \in {"done", "closed"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

SessionEffects == session = ~(strict /\ reply = "oversized" /\ received = declared)
RejectedAfterRead == reply = "oversized" => ~NeedMore(received, declared)
ExpiryWhilePending == reply = "timeout" => phase = "done" /\ NeedMore(received, declared)
InterimOnlyOnDemand == (continued => expect) /\ (phase = "draining" => continued = expect)
OneOutcome == (phase = "done") = (reply \in {"oversized", "timeout", "interrupted"})

=============================================================================
