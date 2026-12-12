---------------------------- MODULE VerifyAllSchedule ----------------------------
EXTENDS Naturals
CONSTANT SkipJoin
VARIABLES overlap, phase, diff, verdict
vars == <<overlap, phase, diff, verdict>>

Init ==
  /\ overlap \in BOOLEAN
  /\ phase = 0
  /\ diff = "idle"
  /\ verdict = "pending"

\* Phase 0 builds and tests the CLI. Phases 1 through 3 check sanitizers,
\* leaks and replay. Phase 4 means all four passed and phase 5 means failure.
Step ==
  /\ phase < 4
  /\ phase' \in {phase + 1, 5}
  /\ diff' = IF (phase' = 1 /\ overlap) \/ (phase' = 4 /\ ~overlap)
             THEN "running" ELSE diff
  /\ UNCHANGED <<overlap, verdict>>

Oracle ==
  /\ diff = "running"
  /\ diff' \in {"pass", "fail"}
  /\ UNCHANGED <<overlap, phase, verdict>>

Finish ==
  /\ phase >= 4
  /\ SkipJoin \/ diff # "running"
  /\ verdict' = IF phase = 4 /\ diff = "pass" THEN "pass" ELSE "fail"
  /\ UNCHANGED <<overlap, phase, diff>>

Advance == verdict = "pending" /\ (Step \/ Oracle \/ Finish)
Next == Advance \/ (verdict # "pending" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)
Joined == verdict # "pending" => diff # "running"
Completed == <> (verdict # "pending")
Sound == verdict # "pending" => ((verdict = "pass") <=> (phase = 4 /\ diff = "pass"))
CliReady == phase = 0 => diff = "idle"
AllChecks == phase = 4 => diff # "idle"
=============================================================================
