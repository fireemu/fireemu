---------------------- MODULE FirestoreRestTransaction ----------------------
EXTENDS Naturals

VARIABLES profile, state, writes, request, response
vars == <<profile, state, writes, request, response>>

Init ==
  /\ profile \in {"emulator", "strict"}
  /\ state \in {"read-write", "read-only"}
  /\ writes = 0
  /\ request = "begin"
  /\ response = "ok"

Commit(nextRequest) ==
  /\ nextRequest \in {"empty commit", "write commit"}
  /\ request' = nextRequest
  /\ CASE state = "refused" ->
       /\ UNCHANGED <<state, writes>>
       /\ response' = "invalid transaction"
     [] state \in {"finished", "rolled back"} ->
       /\ UNCHANGED <<state, writes>>
       /\ response' = "aborted transaction"
     [] state = "read-only" /\ nextRequest = "write commit" ->
       /\ state' = IF profile = "strict" THEN "refused" ELSE state
       /\ response' = "read-only refusal"
       /\ UNCHANGED writes
     [] OTHER ->
       /\ state' = "finished"
       /\ writes' = writes + IF nextRequest = "write commit" THEN 1 ELSE 0
       /\ response' = "ok"

Rollback ==
  /\ request' = "rollback"
  /\ state' = IF state = "finished" THEN state ELSE "rolled back"
  /\ response' = IF state = "finished" THEN "aborted transaction" ELSE "ok"
  /\ UNCHANGED writes

RejectPayload(nextRequest) ==
  /\ nextRequest \in {"conflicting selectors", "batch write with transaction", "malformed transaction"}
  /\ request' = nextRequest
  /\ response' = "invalid payload"
  /\ UNCHANGED <<state, writes>>

Next ==
  /\ UNCHANGED profile
  /\ (Rollback \/ \E r \in {"empty commit", "write commit"} : Commit(r)
               \/ \E payload \in {"conflicting selectors", "batch write with transaction", "malformed transaction"} : RejectPayload(payload))

Spec == Init /\ [][Next]_vars
AtMostOneWrite == writes <= 1
StrictRefusalEnds == response = "read-only refusal" /\ profile = "strict" => state = "refused"
EmulatorRefusalPreserves == response = "read-only refusal" /\ profile = "emulator" => state = "read-only"
PayloadPreserves == [] [((Next /\ response' = "invalid payload") => UNCHANGED <<state, writes>>)]_vars
TerminalCommitRefuses == [] [((Next /\ state \in {"finished", "rolled back", "refused"} /\
                              request' \in {"empty commit", "write commit"}) =>
                              (response' # "ok" /\ UNCHANGED <<state, writes>>))]_vars
=============================================================================
