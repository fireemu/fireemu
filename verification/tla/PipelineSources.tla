------------------------- MODULE PipelineSources -------------------------
EXTENDS Naturals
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
Read == /\ phase \in {"first", "missing"}
        /\ seen' = IF phase = "first" THEN seen \cup {snapshot} ELSE seen
        /\ reads' = IF selector = "tx" THEN reads \cup {phase} ELSE reads
        /\ phase' = IF kind = "documents" /\ phase = "first" THEN "missing" ELSE "done"
        /\ UNCHANGED <<kind, selector, allowed, live, snapshot>>
Next == Start \/ Write \/ Read \/ (phase \in {"denied", "done"} /\ UNCHANGED vars)
Safety == /\ (~Admit => seen = {} /\ reads = {})
          /\ (phase = "done" => seen = {IF selector = "time" THEN 0 ELSE snapshot})
          /\ (phase = "done" /\ selector = "tx" => reads = IF kind = "documents" THEN {"first", "missing"} ELSE {"first"})
=============================================================================
