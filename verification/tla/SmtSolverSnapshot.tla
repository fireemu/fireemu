--------------------------- MODULE SmtSolverSnapshot ---------------------------
CONSTANT Fault
VARIABLES kind, live, pinned, key, executed, stamp, phase
vars == <<kind, live, pinned, key, executed, stamp, phase>>

Init ==
  /\ kind \in {"native", "wrapper"}
  /\ live = "original"
  /\ pinned = "none" /\ key = "none" /\ executed = "none" /\ stamp = "none"
  /\ phase = "start"

Capture ==
  /\ phase = "start"
  /\ pinned' = IF kind = "native" THEN live ELSE "none"
  /\ key' = IF Fault = "cache-wrapper" THEN live ELSE pinned'
  /\ phase' = "captured"
  /\ UNCHANGED <<kind, live, executed, stamp>>

Replace ==
  /\ phase = "captured" /\ live = "original"
  /\ live' = "replacement"
  /\ UNCHANGED <<kind, pinned, key, executed, stamp, phase>>

Check ==
  /\ phase = "captured"
  /\ executed' = IF pinned = "none" \/ Fault = "follow-path" THEN live ELSE pinned
  /\ phase' = "checked"
  /\ UNCHANGED <<kind, live, pinned, key, stamp>>

Publish ==
  /\ phase = "checked"
  /\ stamp' = key /\ phase' = "published"
  /\ UNCHANGED <<kind, live, pinned, key, executed>>

Next == Capture \/ Replace \/ Check \/ Publish \/ (phase = "published" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Capture \/ Check \/ Publish)
CacheMatchesExecution == stamp = "none" \/ stamp = executed
WrapperUncached == kind = "wrapper" => stamp = "none"
Finished == <> (phase = "published")
=============================================================================
