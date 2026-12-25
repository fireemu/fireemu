---------------------- MODULE FsWebChannelCapacity ----------------------
EXTENDS Naturals, FiniteSets

CONSTANT Fault
VARIABLES active, capacity, pending, reply, lastId, prior, priorCapacity, priorPending
vars == <<active, capacity, pending, reply, lastId, prior, priorCapacity, priorPending>>
Limit == 3
Ids == 1..(Limit+1)
Init ==
  /\ active = {} /\ capacity = 0 /\ pending = 0
  /\ reply = "idle" /\ lastId = 0
  /\ prior = {} /\ priorCapacity = 0 /\ priorPending = 0

\* Each successful request contributes one response group before the terminal status.
Open == reply \notin {"limit", "oom"}
Record(id) ==
  /\ Open /\ pending < 3
  /\ lastId' = id /\ prior' = active
  /\ priorCapacity' = capacity /\ priorPending' = pending

Add(id, allocOK) ==
  /\ Record(id)
  /\ LET full == Cardinality(active) = Limit
         grow == Cardinality(active) = capacity
         duplicate == id \in active
     IN /\ reply' = IF duplicate /\ ~(Fault = "fullFirst" /\ full) THEN "duplicate"
                    ELSE IF full THEN "limit"
                    ELSE IF grow /\ ~allocOK THEN "oom"
                    ELSE "add"
        /\ capacity' = IF grow /\ reply' = "add" THEN 2 * capacity + 1 ELSE capacity
        /\ active' = IF reply' = "add" THEN active \cup {id}
                     ELSE IF reply' = "oom" /\ Fault = "lose" THEN {} ELSE active
        /\ pending' = IF reply' = "limit" /\ Fault = "discard" THEN 1 ELSE pending + 1

Remove(id) ==
  /\ Record(id) /\ id \in active
  /\ active' = active \ {id} /\ UNCHANGED capacity
  /\ pending' = pending + 1 /\ reply' = "remove"

Ack ==
  /\ Open /\ pending > 0 /\ pending' = 0 /\ reply' = "idle"
  /\ UNCHANGED <<active, capacity, lastId, prior, priorCapacity, priorPending>>

Next ==
  \/ \E id \in Ids, allocOK \in BOOLEAN : Add(id, allocOK)
  \/ \E id \in Ids : Remove(id)
  \/ Ack
  \/ ~Open /\ UNCHANGED vars

Bounded == Cardinality(active) <= capacity /\ capacity <= Limit /\ active \subseteq Ids
DuplicateFirst ==
  /\ (reply \in {"add", "duplicate", "limit", "oom"} /\ lastId \in prior) =>
       (reply = "duplicate" /\ active = prior /\ capacity = priorCapacity)
  /\ reply = "limit" => Cardinality(prior) = Limit
Admission ==
  /\ reply = "add" => (lastId \notin prior /\ active = prior \cup {lastId})
  /\ reply = "remove" => (active = prior \ {lastId} /\ capacity = priorCapacity)
  /\ reply = "oom" => Cardinality(prior) = priorCapacity
PreserveAllocation == reply = "oom" => (active = prior /\ capacity = priorCapacity)
RetainReplies == reply = "limit" => pending = priorPending + 1

Spec == Init /\ [][Next]_vars
=============================================================================
