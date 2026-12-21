----------------------------- MODULE PubSubNamedControl -----------------------------
(* The control request owns the event loop through all stages. Each generation identifies one
   successful application of a reusable capture, even when the restored values are unchanged. *)
EXTENDS Naturals

CONSTANT MaxRequests
VARIABLES phase, port, remaining, epochs, start, outcome, delivery, notified

vars == <<phase, port, remaining, epochs, start, outcome, delivery, notified>>
Components == {"trees", "appcheck", "timeline", "authEpoch", "pubsub"}

Init ==
  /\ phase = "idle"
  /\ port \in BOOLEAN
  /\ remaining = MaxRequests
  /\ epochs = [c \in Components |-> 0]
  /\ start = epochs
  /\ outcome = "none"
  /\ delivery = 0
  /\ notified = 0

Begin ==
  /\ phase = "idle"
  /\ remaining > 0
  /\ phase' = "timeline"
  /\ start' = epochs
  /\ outcome' = "pending"
  /\ UNCHANGED <<port, remaining, epochs, delivery, notified>>

Prepare ==
  /\ phase \in {"timeline", "appcheck", "pubsub", "trees"}
  /\ \/ /\ phase' = CASE phase = "timeline" -> "appcheck"
                         [] phase = "appcheck" -> IF port THEN "pubsub" ELSE "trees"
                         [] phase = "pubsub" -> "trees"
                         [] OTHER -> "commit"
        /\ UNCHANGED <<outcome, remaining>>
     \/ /\ phase' = "idle"
        /\ outcome' = "failed"
        /\ remaining' = remaining - 1
  /\ UNCHANGED <<port, epochs, start, delivery, notified>>

Commit ==
  /\ phase = "commit"
  /\ phase' = "idle"
  /\ outcome' = "committed"
  /\ remaining' = remaining - 1
  /\ epochs' = [c \in Components |-> IF c = "pubsub" /\ ~port THEN epochs[c] ELSE epochs[c] + 1]
  /\ notified' = epochs'["pubsub"]
  /\ UNCHANGED <<port, start, delivery>>

Tick ==
  /\ phase = "idle"
  /\ delivery' = notified
  /\ UNCHANGED <<phase, port, remaining, epochs, start, outcome, notified>>

Next == Begin \/ Prepare \/ Commit \/ Tick
Spec == Init /\ [][Next]_vars

Whole ==
  /\ outcome = "failed" => epochs = start
  /\ outcome = "committed" =>
      \A c \in Components :
        epochs[c] = (IF c = "pubsub" /\ ~port THEN start[c] ELSE start[c] + 1)
Delivery ==
  /\ notified = epochs["pubsub"]
  /\ delivery <= notified
  /\ ~port => notified = 0
====================================================================================
