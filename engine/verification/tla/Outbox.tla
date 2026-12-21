---- MODULE Outbox ----
EXTENDS Naturals
VARIABLES active, phase
vars == <<active, phase>>
Soft == 2
Hard == Soft + 1
Init == active = 0 /\ phase = "idle"
Add == active < Soft /\ active' = active + 1 /\ UNCHANGED phase
Start == phase = "idle" /\ active > 0 /\ phase' = "writing" /\ UNCHANGED active
Write == phase = "writing" /\ active < Hard /\ active' = active + 1 /\ phase' = "done"
More == phase = "writing" /\ active < Hard /\ active' = active + 1 /\ UNCHANGED phase
Reject == phase = "writing" /\ active = Hard /\ phase' = "done" /\ UNCHANGED active
Finish == phase = "done" /\ active' = active - 1 /\ phase' = "idle"
Drain == phase = "idle" /\ active > 0 /\ active' = active - 1 /\ UNCHANGED phase
Next == More \/ Start \/ Write \/ Reject \/ Finish \/ Drain \/ Add
Spec == Init /\ [][Next]_vars /\ WF_vars(Write \/ Reject) /\ WF_vars(Finish)
Bound == active \in 0..Hard /\ (phase # "idle" => active > 0)
Progress == (phase = "writing") ~> (phase = "idle")
====
