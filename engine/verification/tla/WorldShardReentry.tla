------------------------- MODULE WorldShardReentry -------------------------
EXTENDS Naturals
CONSTANTS EarlyPublish, SkipSibling, EarlyFree, ResetShared, SkipDrain, IgnoreCap
VARIABLES a, b, registered, second, shared, depth, io
vars == <<a, b, registered, second, shared, depth, io>>
MaxDepth == 8

\* A holds the outer turn. A second root may shut down at any time.
Init == /\ a = "waiting" /\ b = "building" /\ registered = FALSE
        /\ second = TRUE /\ shared = TRUE /\ depth = 1 /\ io = "idle"

Attach == /\ b = "building"
          /\ (a # "waiting" \/ ~SkipSibling)
          /\ b' = IF EarlyPublish THEN "live" ELSE "ack"
          /\ registered' \in BOOLEAN
          /\ UNCHANGED <<a, second, shared, depth, io>>
Collect == /\ b = "ack" /\ b' = IF registered THEN "live" ELSE "dead"
           /\ UNCHANGED <<a, registered, second, shared, depth, io>>
Wait == /\ b = "live" /\ b' = "waiting" /\ depth' = depth + 1
        /\ io' = "ready"
        /\ UNCHANGED <<a, registered, second, shared>>
\* More sibling turns may nest, but A's queued RPC can run even at the cap.
Nest == /\ b = "waiting" /\ io = "ready" /\ (depth < MaxDepth \/ IgnoreCap)
        /\ depth' = depth + 1
        /\ UNCHANGED <<a, b, registered, second, shared, io>>
Drain == /\ b = "waiting" /\ io = "ready" /\ ~SkipDrain
         /\ io' = "done"
         /\ UNCHANGED <<a, b, registered, second, shared, depth>>
Resume == /\ b = "waiting" /\ io = "done"
          /\ b' = IF depth = 2 THEN "served" ELSE "waiting"
          /\ depth' = depth - 1
          /\ UNCHANGED <<a, registered, second, shared, io>>
Delete == /\ b = "served" /\ b' = "dead" /\ registered' = FALSE
          /\ UNCHANGED <<a, second, shared, depth, io>>
Cancel == /\ b = "dead" /\ a = "waiting"
          /\ a' = IF EarlyFree THEN "freedOnStack" ELSE "closing"
          /\ UNCHANGED <<b, registered, second, shared, depth, io>>
Unwind == /\ a = "closing" /\ a' = "unwound" /\ depth' = 0
          /\ UNCHANGED <<b, registered, second, shared, io>>
Join == /\ a = "unwound" /\ a' = "dead" /\ shared' = second
        /\ UNCHANGED <<b, registered, second, depth, io>>
OtherJoin == /\ second /\ second' = FALSE /\ shared' = (~ResetShared /\ a # "dead")
             /\ UNCHANGED <<a, b, registered, depth, io>>
Done == /\ a = "dead" /\ ~second /\ UNCHANGED vars
Next == Attach \/ Collect \/ Wait \/ Nest \/ Drain \/ Resume \/ Delete \/ Cancel \/ Unwind \/ Join \/ OtherJoin \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Drain)
PublishedAfterAttach == b \in {"live", "waiting", "served"} => registered
SiblingCanRun == a = "waiting" /\ b \notin {"waiting", "dead"} => ENABLED (Attach \/ Collect \/ Wait \/ Delete)
AncestorCanDrain == b = "waiting" /\ io = "ready" => ENABLED Drain
AncestorProgress == (io = "ready") ~> (b = "waiting" /\ io = "done")
BoundedDepth == depth \in 0..MaxDepth
NoFreeOnStack == a # "freedOnStack"
SharedUntilLastJoin == shared = (second \/ a # "dead")
=============================================================================
