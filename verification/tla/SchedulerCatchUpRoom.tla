------------------------ MODULE SchedulerCatchUpRoom ------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Cap, End, Overlap
VARIABLES queued, completed, skipped, cursor, clock, sampled
vars == <<queued, completed, skipped, cursor, clock, sampled>>

Init ==
  /\ queued = {}
  /\ completed = {}
  /\ skipped = {}
  /\ cursor = 0
  /\ clock = 0
  /\ sampled = 0

Chunk(from, bound, room) ==
  {occ \in 1..End : from < occ /\ occ <= bound /\ occ <= from + room}

NewClock(t) ==
  /\ t > clock
  /\ clock' = t
  /\ UNCHANGED <<queued, completed, skipped, cursor, sampled>>

Sample ==
  /\ sampled < clock
  /\ LET admitted == Chunk(cursor, clock, Cap - Cardinality(queued)) IN
      /\ queued' = queued \cup admitted
      /\ cursor' = cursor + Cardinality(admitted)
  /\ sampled' = clock
  /\ UNCHANGED <<completed, skipped, clock>>

Finish(occ) ==
  /\ occ \in queued
  /\ LET remaining == queued \ {occ}
         batch == Chunk(cursor, clock, Cap - Cardinality(remaining))
     IN
       /\ queued' = IF Overlap THEN remaining ELSE remaining \cup batch
       /\ skipped' = IF Overlap THEN skipped \cup batch ELSE skipped
       /\ cursor' = cursor + Cardinality(batch)
  /\ completed' = completed \cup {occ}
  /\ UNCHANGED <<clock, sampled>>

Next == Sample \/ (\E t \in 1..End : NewClock(t)) \/ (\E occ \in queued : Finish(occ))
        \/ (sampled = clock /\ queued = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

Idle == queued = {} /\ cursor = clock
Partition ==
  /\ queued \cup completed \cup skipped = 1..cursor
  /\ Cardinality(queued) + Cardinality(completed) + Cardinality(skipped) = cursor
  /\ Cardinality(queued) <= Cap
  /\ cursor <= clock
NoFalseIdle == (queued = {} /\ cursor < clock) => ~Idle
IdlePollRetainsBacklog ==
  [][(queued = {} /\ sampled = clock /\ clock' = clock) => cursor' = cursor]_vars
=============================================================================
