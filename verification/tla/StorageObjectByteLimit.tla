------------------------------- MODULE StorageObjectByteLimit -------------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES existed, size, limit, result, generation, data
vars == <<existed, size, limit, result, generation, data>>

Init ==
  /\ existed \in BOOLEAN
  /\ size \in 0..3
  /\ limit \in 1..2
  /\ result = "pending"
  /\ generation = IF existed THEN 1 ELSE 0
  /\ data = IF existed THEN "old" ELSE "absent"

Upload ==
  /\ result = "pending"
  /\ result' = IF size > limit \/ (Fault = "boundary" /\ size = limit) THEN "refused" ELSE "stored"
  /\ generation' = IF result' = "stored" \/ Fault = "early" THEN generation + 1 ELSE generation
  /\ data' = IF result' = "stored" \/ Fault = "early" THEN "new" ELSE data
  /\ UNCHANGED <<existed, size, limit>>

Done == result \in {"stored", "refused"} /\ UNCHANGED vars
Next == Upload \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Upload)

RefusalPreservesObject ==
  result = "refused" => /\ generation = (IF existed THEN 1 ELSE 0)
                        /\ data = (IF existed THEN "old" ELSE "absent")

AcceptedObjectWithinLimit == result = "stored" => size <= limit /\ data = "new"
ResponseMatchesLimit == result # "pending" => ((result = "stored") = (size <= limit))
Completes == <>(result # "pending")
=============================================================================
