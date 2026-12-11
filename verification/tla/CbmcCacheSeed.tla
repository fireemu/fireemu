----------------------------- MODULE CbmcCacheSeed -----------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES original, local, environmentMatches, evidenceValid, finished, writes
vars == <<original, local, environmentMatches, evidenceValid, finished, writes>>

Workers == 1..2
Eligible == environmentMatches /\ evidenceValid

Init ==
  /\ original \in {"missing", "existing"}
  /\ local = original
  /\ environmentMatches \in BOOLEAN
  /\ evidenceValid \in BOOLEAN
  /\ finished = {}
  /\ writes = 0

Seed(worker) ==
  /\ worker \in Workers \ finished
  /\ LET install == (Eligible \/ Fault = "ignore_validation")
                    /\ (local = "missing" \/ Fault = "overwrite")
     IN /\ local' = IF install THEN "seeded" ELSE local
        /\ writes' = IF install THEN writes + 1 ELSE writes
  /\ finished' = finished \cup {worker}
  /\ UNCHANGED <<original, environmentMatches, evidenceValid>>

Next == (\E worker \in Workers : Seed(worker)) \/ (finished = Workers /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

KeepsExisting == original = "existing" => local = "existing"
ChecksProvenance == local = "seeded" => Eligible
CopiesAtMostOnce == writes <= 1

=============================================================================
