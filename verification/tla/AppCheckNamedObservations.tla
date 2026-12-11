------------------------ MODULE AppCheckNamedObservations ------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES phase, commits, present, epoch, namedRing, defaultRing, dynamic, fixed
vars == <<phase, commits, present, epoch, namedRing, defaultRing, dynamic, fixed>>

Init ==
  /\ phase = "ready"
  /\ commits = 0
  /\ present = FALSE
  /\ epoch = 0
  /\ namedRing = 1
  /\ defaultRing = 1
  /\ dynamic = TRUE
  /\ fixed = TRUE

Prepare ==
  /\ phase = "ready" /\ commits < 3
  /\ phase' = "pending"
  /\ epoch' = IF Fault = "early" THEN epoch + 1 ELSE epoch
  /\ UNCHANGED <<commits, present, namedRing, defaultRing, dynamic, fixed>>

Refuse ==
  /\ phase = "pending"
  /\ phase' = "failed"
  /\ UNCHANGED <<commits, present, epoch, namedRing, defaultRing, dynamic, fixed>>

Publish ==
  /\ phase = "pending"
  /\ phase' = "ready"
  /\ commits' = commits + 1
  /\ present' = ~present
  /\ epoch' = epoch + 1
  /\ namedRing' = 0
  /\ defaultRing' = IF Fault = "foreign" THEN 0 ELSE defaultRing
  /\ dynamic' = IF present THEN FALSE ELSE dynamic
  /\ UNCHANGED fixed

ObserveNamed ==
  /\ phase = "ready" /\ present /\ namedRing = 0
  /\ namedRing' = 1
  /\ UNCHANGED <<phase, commits, present, epoch, defaultRing, dynamic, fixed>>

Done ==
  /\ phase = "failed" \/ (phase = "ready" /\ commits = 3)
  /\ UNCHANGED vars

Next == Prepare \/ Refuse \/ Publish \/ ObserveNamed \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Prepare) /\ WF_vars(Refuse \/ Publish)

AtomicPublication ==
  /\ epoch = commits
  /\ present = (commits \in {1, 3})
  /\ IF commits > 0 /\ ~present THEN namedRing = 0 ELSE TRUE

RegistrationsFollowLifecycle == fixed /\ (dynamic = (commits < 2))
OnlyNamedChanges == defaultRing = 1
Completes == <>(phase = "failed" \/ commits = 3)
=============================================================================
