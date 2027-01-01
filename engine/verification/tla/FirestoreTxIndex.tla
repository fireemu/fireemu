------------------------- MODULE FirestoreTxIndex -------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Repair
VARIABLES active, slots, pos, cursor, seen
vars == <<active, slots, pos, cursor, seen>>
Ids == 1..4
Idle == Cardinality(Ids) + 1

Init == /\ active = {}
        /\ slots = <<>>
        /\ pos = [i \in Ids |-> 0]
        /\ cursor = Idle
        /\ seen = {}

Begin(i) ==
  /\ i \notin active
  /\ active' = active \cup {i}
  /\ slots' = Append(slots, i)
  /\ pos' = [pos EXCEPT ![i] = Len(slots) + 1]

Release(i) ==
  LET last == slots[Len(slots)] IN
  /\ i \in active
  /\ active' = active \ {i}
  /\ slots' = SubSeq([slots EXCEPT ![pos[i]] = last], 1, Len(slots) - 1)
  /\ pos' = IF Repair THEN [pos EXCEPT ![last] = pos[i]] ELSE pos

(* The lock check can expire the current holder while scanning backwards. *)
Scan ==
  /\ cursor \in Ids
  /\ cursor' = cursor - 1
  /\ \/ /\ Release(slots[cursor])
        /\ UNCHANGED seen
     \/ /\ seen' = seen \cup {slots[cursor]}
        /\ UNCHANGED <<active, slots, pos>>

Next ==
  \/ /\ cursor = Idle
     /\ seen' = {}
     /\ \/ /\ cursor' = Idle
           /\ \E i \in Ids : Begin(i) \/ Release(i)
        \/ /\ cursor' = Len(slots)
           /\ UNCHANGED <<active, slots, pos>>
  \/ Scan
  \/ /\ cursor = 0
     /\ cursor' = Idle
     /\ UNCHANGED <<active, slots, pos, seen>>

IndexExact ==
  /\ Len(slots) = Cardinality(active)
  /\ \A i \in active : pos[i] \in DOMAIN slots /\ slots[pos[i]] = i
  /\ cursor = Idle \/ (cursor <= Len(slots) /\ seen = {slots[j] : j \in (cursor+1)..Len(slots)})

Spec == Init /\ [][Next]_vars
=============================================================================
