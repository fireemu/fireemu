------------------------- MODULE ScheduledOverlap -------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Jobs, Times, Cap
VARIABLES strict, running, pending, manual, skipped, cursor, sampled, target, phase
vars == <<strict, running, pending, manual, skipped, cursor, sampled, target, phase>>
Occurrences == Jobs \X Times

Init ==
  /\ strict \in BOOLEAN
  /\ running = {}
  /\ pending = {}
  /\ manual = {}
  /\ skipped = {}
  /\ cursor = 0
  /\ sampled = {}
  /\ target = 0
  /\ phase = "ready"

SetRunning(jobs) ==
  /\ phase = "ready"
  /\ running' = jobs
  /\ UNCHANGED <<strict, pending, manual, skipped, cursor, sampled, target, phase>>

Manual(job) ==
  /\ manual' = manual \cup {job}
  /\ UNCHANGED <<strict, running, pending, skipped, cursor, sampled, target, phase>>

Start(t) ==
  /\ phase = "ready"
  /\ t > cursor
  /\ target' = t
  /\ sampled' = running
  /\ phase' = "sweeping"
  /\ UNCHANGED <<strict, running, pending, manual, skipped, cursor>>

Due == {occ \in Occurrences : cursor < occ[2] /\ occ[2] <= target}
EarlierInJob(occ) == {candidate \in Due : candidate[1] = occ[1] /\ candidate[2] < occ[2]}
Overlaps(occ) == occ[1] \in sampled
BeyondCap(occ) == Cardinality(EarlierInJob(occ)) >= Cap
Drop == {occ \in Due : strict /\ (Overlaps(occ) \/ BeyondCap(occ))}

Sweep ==
  /\ phase = "sweeping"
  /\ pending' = pending \cup (Due \ Drop)
  /\ skipped' = skipped \cup Drop
  /\ cursor' = target
  /\ phase' = "ready"
  /\ UNCHANGED <<strict, running, manual, sampled, target>>

Next ==
  (\E jobs \in SUBSET Jobs : SetRunning(jobs)) \/
  (\E job \in Jobs : Manual(job)) \/
  (\E t \in Times : Start(t)) \/ Sweep
Spec == Init /\ [][Next]_vars /\ WF_vars(Sweep)

AdvanceOnce ==
  /\ pending \cap skipped = {}
  /\ pending \cup skipped = {occ \in Occurrences : occ[2] <= cursor}
WhenSweeping == phase = "sweeping" => sampled = running
NoEmulatorSkip == ~strict => skipped = {}
SweepRule ==
  [][(phase = "sweeping" /\ cursor' > cursor) =>
        (skipped' \ skipped = Drop /\ pending' \ pending = Due \ Drop)]_vars
StrictBatchCap ==
  [][(strict /\ cursor' > cursor) =>
       \A job \in Jobs : Cardinality({occ \in pending' \ pending : occ[1] = job}) <= Cap]_vars
ManualAdmission == [][(manual' # manual) => UNCHANGED <<pending, skipped, cursor>>]_vars
SweepsFinish == (phase = "sweeping") ~> (phase = "ready")
=============================================================================
