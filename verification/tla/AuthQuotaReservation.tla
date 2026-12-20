--------------------------- MODULE AuthQuotaReservation ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT AcceptStale
VARIABLES mode, phase, held, charged, reserved, committed, observed, exceeded, change, staleCommit
vars == <<mode, phase, held, charged, reserved, committed, observed, exceeded, change, staleCommit>>

\* Two requests compete for a single bucket with a limit of one. A change invalidates outstanding reservations.
Requests == 1..2
Init == /\ mode \in {"off", "observe", "enforce"}
        /\ phase = [r \in Requests |-> "idle"]
        /\ held = {} /\ charged = {} /\ exceeded = {}
        /\ reserved = 0 /\ committed = 0 /\ observed = 0
        /\ change = "none" /\ staleCommit = FALSE

Over == reserved + committed >= 1
Reserve(r) ==
  LET allow == mode # "enforce" \/ ~Over
      track == allow /\ mode # "off"
  IN /\ phase[r] = "idle" /\ change = "none"
     /\ phase' = [phase EXCEPT ![r] = IF allow THEN "reserved" ELSE "refused"]
     /\ held' = IF track THEN held \cup {r} ELSE held
     /\ reserved' = IF track THEN reserved + 1 ELSE reserved
     /\ exceeded' = IF mode = "observe" /\ Over THEN exceeded \cup {r} ELSE exceeded
     /\ UNCHANGED <<mode, charged, committed, observed, change, staleCommit>>

Change == /\ change = "none"
          /\ change' \in {"generation", "mode", "window", "limit"}
          /\ UNCHANGED <<mode, phase, held, charged, reserved, committed, observed, exceeded, staleCommit>>

Current == change = "none" \/ (mode = "off" /\ change \in {"window", "limit"})
Finish(r, success) ==
  LET publish == success /\ (Current \/ AcceptStale)
      bill == publish /\ r \in held
  IN /\ phase[r] = "reserved"
     /\ phase' = [phase EXCEPT ![r] = IF publish THEN "published" ELSE "released"]
     /\ held' = held \ {r}
     /\ reserved' = IF r \in held THEN reserved - 1 ELSE reserved
     /\ charged' = IF bill THEN charged \cup {r} ELSE charged
     /\ committed' = IF bill THEN committed + 1 ELSE committed
     /\ observed' = IF bill /\ r \in exceeded THEN observed + 1 ELSE observed
     /\ staleCommit' = (staleCommit \/ (publish /\ ~Current))
     /\ UNCHANGED <<mode, exceeded, change>>

Done == /\ change # "none" /\ (\A r \in Requests : phase[r] # "reserved")
        /\ UNCHANGED vars
Next == (\E r \in Requests : Reserve(r) \/ Finish(r, TRUE) \/ Finish(r, FALSE)) \/ Change \/ Done
Spec == Init /\ [][Next]_vars
Accounting == /\ held = {r \in Requests : phase[r] = "reserved" /\ mode # "off"}
              /\ charged = {r \in Requests : phase[r] = "published" /\ mode # "off"}
              /\ reserved = Cardinality(held) /\ committed = Cardinality(charged)
              /\ observed = Cardinality(charged \cap exceeded)
Limit == mode = "enforce" => reserved + committed <= 1
Fresh == ~staleCommit
=============================================================================
