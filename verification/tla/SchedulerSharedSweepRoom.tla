---------------------- MODULE SchedulerSharedSweepRoom ----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Jobs, Cap
VARIABLES retained, backlog, sampled, chunk, counted, admitted, phase
vars == <<retained, backlog, sampled, chunk, counted, admitted, phase>>

Init ==
  /\ retained \in 0..Cap
  /\ backlog \in BOOLEAN
  /\ sampled = 0
  /\ chunk = 0
  /\ counted = {}
  /\ admitted = {}
  /\ phase = "ready"

Start ==
  /\ phase = "ready"
  /\ sampled' = retained
  /\ chunk' = IF retained < Cap THEN Cap - retained ELSE IF backlog THEN 0 ELSE 1
  /\ phase' = "sweep"
  /\ UNCHANGED <<retained, backlog, counted, admitted>>

Process(job, busy) ==
  /\ phase = "sweep"
  /\ job \notin counted
  /\ counted' = counted \cup {job}
  /\ admitted' = IF chunk = 0 \/ busy THEN admitted ELSE admitted \cup {job}
  /\ retained' = sampled + Cardinality(admitted')
  /\ UNCHANGED <<backlog, sampled, chunk, phase>>

Finish ==
  /\ phase = "sweep"
  /\ counted = Jobs
  /\ phase' = "done"
  /\ UNCHANGED <<retained, backlog, sampled, chunk, counted, admitted>>

Next == Start \/ Finish \/ (\E job \in Jobs, busy \in BOOLEAN : Process(job, busy)) \/
        (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
FixedChunk == phase # "ready" => chunk = IF sampled < Cap THEN Cap - sampled ELSE IF backlog THEN 0 ELSE 1
RetainedAccounting == phase # "ready" => retained = sampled + Cardinality(admitted)
FullBacklogHeld == phase # "ready" /\ sampled >= Cap /\ backlog => admitted = {}
=============================================================================
