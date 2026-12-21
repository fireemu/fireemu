---------------------------- MODULE VerifyAllSchedule ----------------------------
EXTENDS Naturals
CONSTANTS SkipJoin, SkipProgramJoin
VARIABLES overlap, phase, diff, program, verdict
vars == <<overlap, phase, diff, program, verdict>>

Init ==
  /\ overlap \in BOOLEAN
  /\ phase = 0
  /\ diff = "idle"
  /\ program = "running"
  /\ verdict = "pending"

\* Phase 0 builds and tests the CLI. Phases 1 through 3 check sanitizers,
\* leaks and replay. Phase 4 means all four passed and phase 5 means failure.
Step ==
  /\ phase < 4
  /\ phase' \in {phase + 1, 5}
  /\ diff' = IF (phase' = 1 /\ overlap) \/ (phase' = 4 /\ ~overlap)
             THEN "running" ELSE diff
  /\ UNCHANGED <<overlap, program, verdict>>

Oracle ==
  /\ diff = "running"
  /\ diff' \in {"pass", "fail"}
  /\ UNCHANGED <<overlap, phase, program, verdict>>

Program ==
  /\ program = "running"
  /\ program' \in {"pass", "fail"}
  /\ UNCHANGED <<overlap, phase, diff, verdict>>

Finish ==
  /\ phase >= 4
  /\ SkipJoin \/ diff # "running"
  /\ SkipProgramJoin \/ program # "running"
  /\ verdict' = IF phase = 4 /\ diff = "pass" /\ program = "pass" THEN "pass" ELSE "fail"
  /\ UNCHANGED <<overlap, phase, diff, program>>

Advance == verdict = "pending" /\ (Step \/ Oracle \/ Program \/ Finish)
Next == Advance \/ (verdict # "pending" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)
Joined == verdict # "pending" => (diff # "running" /\ program # "running")
Completed == <> (verdict # "pending")
Sound == verdict # "pending" => ((verdict = "pass") <=> (phase = 4 /\ diff = "pass" /\ program = "pass"))
CliReady == phase = 0 => diff = "idle"
AllChecks == phase = 4 => diff # "idle"
=============================================================================
