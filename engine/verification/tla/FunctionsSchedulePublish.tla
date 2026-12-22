--------------------- MODULE FunctionsSchedulePublish ---------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES phase, regional, peers, job, messages, delivered
vars == <<phase, regional, peers, job, messages, delivered>>
Init == /\ phase = "new" /\ regional \in BOOLEAN /\ peers \in 0..2
        /\ job = 0 /\ messages = 0 /\ delivered = 0
Reserve == /\ phase = "new" /\ phase' = "reserved"
           /\ UNCHANGED <<regional, peers, job, messages, delivered>>
Abort == /\ phase = "new" /\ phase' = "aborted"
         /\ UNCHANGED <<regional, peers, job, messages, delivered>>
Fail == /\ phase = "reserved" /\ regional /\ phase' = "failed"
        /\ job' = 1 /\ UNCHANGED <<regional, peers, messages, delivered>>
Commit == /\ phase = "reserved" /\ phase' = "committed"
          /\ messages' = IF regional THEN 1 ELSE 0
          /\ job' = IF regional /\ Fault THEN 2 ELSE 1
          /\ delivered' = messages' * peers
          /\ UNCHANGED <<regional, peers>>
Done == phase \in {"committed", "aborted", "failed"} /\ UNCHANGED vars
Next == Reserve \/ Abort \/ Fail \/ Commit \/ Done
Spec == Init /\ [][Next]_vars
Atomic == /\ job = IF phase \in {"committed", "failed"} THEN 1 ELSE 0
          /\ messages = IF regional /\ phase = "committed" THEN job ELSE 0
          /\ delivered = messages * peers
=============================================================================
