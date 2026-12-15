---------------------------- MODULE StorageXmlMpu ----------------------------
EXTENDS Naturals

(* One upload ID, two part numbers and two independently scheduled writers. A nonzero tag identifies the bytes as well as their ETag. Tag 1 is short, tag 2 meets the minimum. A zero in a manifest skips that part number. XML parsing and signature validation are outside this model. *)
CONSTANTS AllowStale, PublishAgain
VARIABLES phase, pending, parts, request, object, publications, acceptedFrom
vars == <<phase, pending, parts, request, object, publications, acceptedFrom>>

Indices == 1..2
Tags == 1..2
Slots == [Indices -> 0..2]
Empty == <<0, 0>>
Idle == <<0, 0>>
Writes == (Indices \X Tags) \cup {Idle}

Init ==
  /\ phase = "new"
  /\ pending = <<Idle, Idle>>
  /\ parts = Empty
  /\ request = Empty
  /\ object = Empty
  /\ publications = 0
  /\ acceptedFrom = Empty

(* A failed start releases the reserved slot before returning to the caller. *)
Start(replyReady) ==
  /\ phase = "new"
  /\ phase' = IF replyReady THEN "active" ELSE "new"
  /\ UNCHANGED <<pending, parts, request, object, publications, acceptedFrom>>

BeginPut(w) ==
  /\ phase = "active"
  /\ pending[w] = Idle
  /\ \E write \in Writes \ {Idle} : pending' = [pending EXCEPT ![w] = write]
  /\ UNCHANGED <<phase, parts, request, object, publications, acceptedFrom>>

(* Late writes and failed validations release the writer without restoring a closed session or displacing a good part. *)
FinishPut(w, valid) ==
  /\ pending[w] # Idle
  /\ pending' = [pending EXCEPT ![w] = Idle]
  /\ parts' = IF phase = "active" /\ valid
              THEN [parts EXCEPT ![pending[w][1]] = pending[w][2]]
              ELSE parts
  /\ UNCHANGED <<phase, request, object, publications, acceptedFrom>>

Matches(m, p) == \A i \in Indices : m[i] = 0 \/ m[i] = p[i]
Sized(m) == m[2] = 0 \/ m[1] # 1

(* A client may prepare completion from a proper subset. Either writer can still replace a part before the server checks the manifest. *)
Prepare ==
  /\ phase = "active"
  /\ request = Empty
  /\ \E m \in Slots \ {Empty} : Matches(m, parts) /\ request' = m
  /\ UNCHANGED <<phase, pending, parts, object, publications, acceptedFrom>>

Complete(replyReady) ==
  /\ request # Empty
  /\ request' = Empty
  /\ IF replyReady /\ phase = "active" /\ Sized(request) /\ (AllowStale \/ Matches(request, parts))
     THEN /\ phase' = "done"
          /\ acceptedFrom' = parts
          /\ parts' = Empty
          /\ object' = request
          /\ publications' = publications + 1
     ELSE UNCHANGED <<phase, parts, object, publications, acceptedFrom>>
  /\ UNCHANGED pending

Cancel ==
  /\ phase = "active"
  /\ phase' = "aborted"
  /\ parts' = Empty
  /\ UNCHANGED <<pending, request, object, publications, acceptedFrom>>

Retry ==
  /\ phase = "done"
  /\ publications' = IF PublishAgain THEN publications + 1 ELSE publications
  /\ UNCHANGED <<phase, pending, parts, request, object, acceptedFrom>>

Next ==
  \/ \E ready \in BOOLEAN : Start(ready)
  \/ \E w \in Indices : BeginPut(w) \/ (\E valid \in BOOLEAN : FinishPut(w, valid))
  \/ Prepare
  \/ \E allocated \in BOOLEAN : Complete(allocated)
  \/ Cancel
  \/ Retry
  \/ phase = "aborted" /\ UNCHANGED vars

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ phase \in {"new", "active", "done", "aborted"}
  /\ pending \in [Indices -> Writes]
  /\ {parts, request, object, acceptedFrom} \subseteq Slots
  /\ publications \in Nat

Released == phase # "active" => parts = Empty
Once == publications = (IF phase = "done" THEN 1 ELSE 0)
CurrentParts ==
  IF phase = "done" THEN object # Empty /\ Matches(object, acceptedFrom) /\ Sized(object)
  ELSE object = Empty

TerminalStable == phase \in {"done", "aborted"} => UNCHANGED <<phase, parts, object, publications>>
(* A failed allocation discards the completion request but leaves the live session available for retry. *)
Retained == (phase = "active" /\ request # Empty /\ request' = Empty /\ publications' = publications) => UNCHANGED <<phase, parts, object>>
Closed == [][TerminalStable /\ Retained]_vars
=============================================================================
