------------------------ MODULE RtdbSseAnonymousRules ------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES phase, access, keep, allowed, pending
vars == <<phase, access, keep, allowed, pending>>

Init == /\ phase = "http" /\ access = "anonymous" /\ keep = TRUE
        /\ allowed = TRUE /\ pending = <<>>

Start(who, persists) ==
  /\ phase = "http"
  /\ phase' = "live" /\ access' = who /\ keep' = persists /\ allowed' = TRUE
  /\ pending' = <<"put">>

Loss(nextAllowed) == access = "anonymous" /\ ~nextAllowed

Reevaluate(nextAllowed, overlaps) ==
  /\ phase = "live"
  /\ allowed' = ~Loss(nextAllowed)
  /\ IF Loss(nextAllowed) /\ Fault # "notifyRevoked"
     THEN /\ phase' = "draining"
          /\ pending' = IF Len(pending) = 2 THEN pending
                        ELSE IF Fault = "cancelFirst" THEN <<"cancel">> \o pending
                        ELSE Append(pending, "cancel")
     ELSE /\ phase' = IF overlaps /\ Len(pending) = 2 THEN "draining" ELSE phase
          /\ pending' = IF overlaps /\ Len(pending) < 2 THEN Append(pending, "put") ELSE pending
  /\ UNCHANGED <<access, keep>>

Drain ==
  /\ phase \in {"live", "draining"} /\ Len(pending) > 0
  /\ pending' = Tail(pending)
  /\ UNCHANGED <<phase, access, keep, allowed>>

Finish ==
  /\ phase = "draining" /\ pending = <<>>
  /\ phase' = IF keep THEN "http" ELSE "closed"
  /\ UNCHANGED <<access, keep, allowed, pending>>

Next ==
  \/ \E who \in {"anonymous", "owner"}, persists \in BOOLEAN: Start(who, persists)
  \/ \E same, committed, nextAllowed, overlaps \in BOOLEAN:
       IF same /\ committed THEN Reevaluate(nextAllowed, overlaps) ELSE UNCHANGED vars
  \/ Drain
  \/ Finish

RevokedDetached == phase = "live" => allowed
CancelLast == \A i \in 1..Len(pending): pending[i] = "cancel" => i = Len(pending) /\ phase = "draining"
Capacity == Len(pending) <= 2
ResumeEmpty == phase \in {"http", "closed"} => pending = <<>>
==============================================================================
