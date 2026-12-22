------------------------ MODULE FirestorePartitionUnary -----------------------
CONSTANT Fault
VARIABLES strict, schema, parsed, request, query, indexed, shape, token, stage, result
vars == <<strict, schema, parsed, request, query, indexed, shape, token, stage, result>>
inputs == <<strict, schema, parsed, request, query, indexed, shape, token>>

Init ==
    /\ strict \in BOOLEAN /\ schema \in BOOLEAN /\ parsed \in BOOLEAN
    /\ request \in BOOLEAN /\ query \in BOOLEAN /\ indexed \in BOOLEAN
    /\ shape \in BOOLEAN /\ token \in BOOLEAN
    /\ stage = "read" /\ result = "pending"

Finish(r) == /\ result' = r /\ stage' = "done"
Proceed(s) == /\ stage' = s /\ UNCHANGED result

Read == /\ stage = "read"
        /\ IF strict /\ ~schema THEN Finish("BadRequest")
           ELSE IF ~parsed THEN Finish("parse")
           ELSE Proceed("validate")
Validate == /\ stage = "validate"
            /\ IF ~request THEN Finish("request")
               ELSE IF ~query THEN Finish("query")
               ELSE Proceed("plan")
Plan == /\ stage = "plan"
        /\ IF strict /\ ~indexed /\ Fault # "skip" THEN Finish("missing")
           ELSE Proceed("partition")
Partition == /\ stage = "partition"
             /\ IF ~shape THEN Finish("shape")
                ELSE IF ~token THEN Finish("token")
                ELSE Finish("page")
Done == /\ stage = "done" /\ UNCHANGED <<stage, result>>
Next == /\ UNCHANGED inputs /\ (Read \/ Validate \/ Plan \/ Partition \/ Done)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

IndexBeforePage == strict /\ ~indexed => stage # "partition" /\ result \notin {"token", "page", "shape"}
RequestFirst == result \in {"missing", "shape", "token", "page"} => parsed /\ (~strict \/ schema) /\ request /\ query
Served == stage = "done" => (result = "page") = (parsed /\ request /\ query /\ shape /\ token /\ (~strict \/ (schema /\ indexed)))
Completes == <>(stage = "done")
=============================================================================
