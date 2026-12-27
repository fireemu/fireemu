------------------------- MODULE WorldShardReentry -------------------------
EXTENDS Naturals
CONSTANTS EarlyPublish, SkipSibling, EarlyFree, ResetShared
VARIABLES a, b, registered, second, shared
vars == <<a, b, registered, second, shared>>

\* While world A is in a reentrant wait on a shard, attach, serve, and delete sibling world B on the same shard.
\* Another root may shut down at any time.
Init == /\ a = "waiting" /\ b = "building" /\ registered = FALSE
        /\ second = TRUE /\ shared = TRUE

Attach == /\ b = "building"
          /\ (a # "waiting" \/ ~SkipSibling)
          /\ b' = IF EarlyPublish THEN "live" ELSE "ack"
          /\ registered' \in BOOLEAN
          /\ UNCHANGED <<a, second, shared>>
Collect == /\ b = "ack" /\ b' = IF registered THEN "live" ELSE "dead"
           /\ UNCHANGED <<a, registered, second, shared>>
Serve == /\ b = "live" /\ b' = "served"
         /\ UNCHANGED <<a, registered, second, shared>>
Delete == /\ b = "served" /\ b' = "dead" /\ registered' = FALSE
          /\ UNCHANGED <<a, second, shared>>
Cancel == /\ b = "dead" /\ a = "waiting"
          /\ a' = IF EarlyFree THEN "freedOnStack" ELSE "closing"
          /\ UNCHANGED <<b, registered, second, shared>>
Unwind == /\ a = "closing" /\ a' = "unwound"
          /\ UNCHANGED <<b, registered, second, shared>>
Join == /\ a = "unwound" /\ a' = "dead" /\ shared' = second
        /\ UNCHANGED <<b, registered, second>>
OtherJoin == /\ second /\ second' = FALSE /\ shared' = (~ResetShared /\ a # "dead")
             /\ UNCHANGED <<a, b, registered>>
Done == /\ a = "dead" /\ ~second /\ UNCHANGED vars
Next == Attach \/ Collect \/ Serve \/ Delete \/ Cancel \/ Unwind \/ Join \/ OtherJoin \/ Done
Spec == Init /\ [][Next]_vars
PublishedAfterAttach == b \in {"live", "served"} => registered
SiblingCanRun == a = "waiting" /\ b # "dead" => ENABLED (Attach \/ Collect \/ Serve \/ Delete)
NoFreeOnStack == a # "freedOnStack"
SharedUntilLastJoin == shared = (second \/ a # "dead")
=============================================================================
