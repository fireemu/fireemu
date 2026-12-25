---------------------- MODULE FirestoreGrpcPartition -----------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES strict, selectors, validRequest, validOrder, validCursor, indexed, shape, token, stage, result
inputs == <<strict, selectors, validRequest, validOrder, validCursor, indexed, shape, token>>
vars == <<inputs, stage, result>>

Init == /\ strict \in BOOLEAN /\ selectors \in 0..2
        /\ validRequest \in BOOLEAN /\ validOrder \in BOOLEAN /\ validCursor \in BOOLEAN
        /\ indexed \in BOOLEAN /\ shape \in BOOLEAN /\ token \in BOOLEAN
        /\ stage = "request" /\ result = "pending"

Check(next) == /\ stage' = next /\ UNCHANGED result
Stop(reason) == /\ stage' = "done" /\ result' = reason

Request == /\ stage = "request"
           /\ IF validRequest THEN Check("decode") ELSE Stop("precondition")
Decode == /\ stage = "decode"
          /\ IF selectors > 1 THEN Stop("multiple")
             ELSE IF ~validOrder THEN Stop("order")
             ELSE Check("query")
Query == /\ stage = "query"
         /\ IF ~validCursor THEN Stop("cursor")
            ELSE IF Fault = "skip" THEN Check("partition")
            ELSE Check("plan")
Plan == /\ stage = "plan"
        /\ IF strict /\ ~indexed THEN Stop("index")
           ELSE IF Fault = "late" /\ ~token THEN Stop("token")
           ELSE Check("partition")
Partition == /\ stage = "partition"
             /\ IF ~shape THEN Stop("shape")
                ELSE IF ~token THEN Stop("token")
                ELSE Stop("page")
Done == /\ stage = "done" /\ UNCHANGED <<stage, result>>
Next == /\ UNCHANGED inputs /\ (Request \/ Decode \/ Query \/ Plan \/ Partition \/ Done)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

General == validRequest /\ selectors <= 1 /\ validOrder /\ validCursor
Planned == ~strict \/ indexed
RequestFirst == stage = "done" /\ ~General =>
               result = (IF ~validRequest THEN "precondition"
                         ELSE IF selectors > 1 THEN "multiple"
                         ELSE IF ~validOrder THEN "order" ELSE "cursor")
IndexFirst == General /\ ~Planned => stage # "partition" /\ (stage = "done" => result = "index")
Allowed == General /\ Planned /\ stage = "done" =>
          result = (IF ~shape THEN "shape" ELSE IF ~token THEN "token" ELSE "page")
Completes == <> (stage = "done")
==============================================================================
