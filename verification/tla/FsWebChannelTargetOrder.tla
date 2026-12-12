--------------------- MODULE FsWebChannelTargetOrder ---------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Fault
VARIABLES slots, seen, version, sent, boundary, affected, refreshed
vars == <<slots, seen, version, sent, boundary, affected, refreshed>>
Ids == {2, 7, 9}
Slots == 1..3
Active == {slots[i] : i \in Slots} \ {0}
Init == /\ slots = [i \in Slots |-> 0]
        /\ seen = 0 /\ version = 0
        /\ sent = <<>> /\ boundary = FALSE /\ affected = {} /\ refreshed = FALSE

\* Add and remove complete between refreshes. A new target starts at the current snapshot.
Clear == /\ sent' = <<>> /\ boundary' = FALSE /\ affected' = {} /\ refreshed' = FALSE
Add(id) ==
  /\ id \notin Active
  /\ LET first == CHOOSE i \in Slots : slots[i] = 0 /\ \A j \in 1..(i-1) : slots[j] # 0
     IN slots' = [slots EXCEPT ![first] = id]
  /\ seen' = version
  /\ UNCHANGED version
  /\ Clear
Remove(i) ==
  /\ slots[i] # 0
  /\ slots' = [slots EXCEPT ![i] = 0]
  /\ UNCHANGED <<seen, version>>
  /\ Clear

\* Project the live slots in insertion order or insert their IDs in numeric order.
RECURSIVE Insert(_, _)
Insert(plan, id) ==
  IF Len(plan) = 0 \/ Fault = "slotOrder" THEN Append(plan, id)
  ELSE IF id < Head(plan) THEN <<id>> \o plan
  ELSE <<Head(plan)>> \o Insert(Tail(plan), id)
RECURSIVE Plan(_)
Plan(n) ==
  IF n = 0 THEN <<>>
  ELSE IF slots[n] = 0 THEN Plan(n-1)
  ELSE Insert(Plan(n-1), slots[n])

\* Foreign and no-op commits leave this database version unchanged.
Commit(local, changed) ==
  /\ version < 2
  /\ version' = IF local THEN version + 1 ELSE version
  /\ UNCHANGED slots
  /\ refreshed' = local
  /\ affected' = IF local THEN changed \cap Active ELSE {}
  /\ seen' = version'
  /\ LET fresh == seen # version'
     IN /\ sent' = IF fresh THEN SelectSeq(Plan(3), LAMBDA id : id \in changed) ELSE <<>>
        /\ boundary' = (fresh /\ (IF Fault = "changedOnly" THEN Len(sent') > 0 ELSE Active # {}))

Next ==
  \/ \E id \in Ids : Add(id)
  \/ \E i \in Slots : Remove(i)
  \/ \E local \in BOOLEAN, changed \in SUBSET Ids : Commit(local, changed)

OrderedDelivery == \A i, j \in DOMAIN sent : i < j => sent[i] < sent[j]
ExactlyOnce == /\ {sent[i] : i \in DOMAIN sent} = affected
               /\ Len(sent) = Cardinality(affected)
SnapshotBoundary == boundary = (refreshed /\ Active # {})
Spec == Init /\ [][Next]_vars
=============================================================================
