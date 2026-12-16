------------------------- MODULE PipelineSources -------------------------
EXTENDS Naturals
CONSTANT Eager \* TRUE: each document is recorded as it is read (the defect)
VARIABLES kind, selector, allowed, live, snapshot, seen, reads, phase
vars == <<kind, selector, allowed, live, snapshot, seen, reads, phase>>
Init == /\ kind \in {"documents", "collection", "group", "database", "union"}
        /\ selector \in {"latest", "tx", "time"}
        /\ allowed \in BOOLEAN
        /\ live = 1 /\ snapshot = 0 /\ seen = {} /\ reads = {} /\ phase = "start"
Admit == allowed /\ (selector = "latest" \/ kind \notin {"database", "union"})
Start == /\ phase = "start"
         /\ phase' = IF Admit THEN "first" ELSE "denied"
         /\ snapshot' = IF selector = "time" THEN 0 ELSE live
         /\ UNCHANGED <<kind, selector, allowed, live, seen, reads>>
Write == /\ live < 3 /\ live' = live + 1
         /\ UNCHANGED <<kind, selector, allowed, snapshot, seen, reads, phase>>
Named == IF kind = "documents" THEN {"first", "missing"} ELSE {"first"}
Last == phase = "missing" \/ kind # "documents"
Read == /\ phase \in {"first", "missing"}
        /\ seen' = IF phase = "first" THEN seen \cup {snapshot} ELSE seen
        /\ reads' = IF selector # "tx" THEN reads
                    ELSE IF Eager THEN reads \cup {phase}
                    ELSE IF Last THEN Named ELSE reads
        /\ phase' = IF Last THEN "done" ELSE "missing"
        /\ UNCHANGED <<kind, selector, allowed, live, snapshot>>
\* Any read may run out of memory, the second one after the first succeeded.
Fail == /\ phase \in {"first", "missing"} /\ phase' = "failed"
        /\ UNCHANGED <<kind, selector, allowed, live, snapshot, seen, reads>>
Next == Start \/ Write \/ Read \/ Fail \/ (phase \in {"denied", "done", "failed"} /\ UNCHANGED vars)
Safety == /\ (~Admit => seen = {} /\ reads = {})
          /\ (phase = "done" => seen = {IF selector = "time" THEN 0 ELSE snapshot})
          /\ (phase = "done" /\ selector = "tx" => reads = IF kind = "documents" THEN {"first", "missing"} ELSE {"first"})
FailureRecordsNothing == phase = "failed" => reads = {}
=============================================================================
