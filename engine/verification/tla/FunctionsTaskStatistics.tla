--------------------- MODULE FunctionsTaskStatistics ---------------------
EXTENDS Naturals, Sequences

CONSTANTS Capacity, SplitSameInstant, ShareHistory
VARIABLES at, buckets, count, history
vars == <<at, buckets, count, history>>

Init ==
  /\ at = 0
  /\ buckets = <<>>
  /\ count = 0
  /\ history = 0

Record ==
  /\ count < 5
  /\ LET observed == IF Len(buckets) > 0 /\ buckets[Len(buckets)] = at /\ ~SplitSameInstant
                    THEN buckets ELSE Append(buckets, at)
     IN buckets' = IF Len(observed) > Capacity THEN Tail(observed) ELSE observed
  /\ count' = count + 1
  /\ UNCHANGED <<at, history>>

Advance ==
  /\ at < 3
  /\ at' = at + 1
  /\ UNCHANGED <<buckets, count, history>>

OrdinaryCompletion ==
  /\ history < 1
  /\ history' = history + 1
  /\ buckets' = IF ShareHistory /\ Len(buckets) > 0 THEN Tail(buckets) ELSE buckets
  /\ UNCHANGED <<at, count>>

Idle == UNCHANGED vars
Spec == Init /\ [][Record \/ Advance \/ OrdinaryCompletion \/ Idle]_vars
OneBucketPerInstant == \A i,j \in 1..Len(buckets) : i # j => buckets[i] # buckets[j]
HistoryIndependent == count > 0 => Len(buckets) > 0
Bounded == Len(buckets) <= Capacity
=============================================================================
