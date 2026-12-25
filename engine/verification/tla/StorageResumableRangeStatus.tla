----------------------- MODULE StorageResumableRangeStatus -----------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES total, original, bytes, phase, beforePhase, operation
vars == <<total, original, bytes, phase, beforePhase, operation>>

Init ==
  /\ total = 0
  /\ original = 0
  /\ bytes = 0
  /\ phase = "active"
  /\ beforePhase = phase
  /\ operation = "start"

Probe ==
  /\ phase' = IF Fault = "probe_publishes" /\ phase = "active" THEN "final" ELSE phase
  /\ beforePhase' = phase
  /\ operation' = "probe"
  /\ UNCHANGED <<total, original, bytes>>

Declare ==
  /\ phase = "active"
  /\ \E requested \in 2..3:
       /\ total' = IF total = 0 \/ Fault = "replace_total" THEN requested ELSE total
       /\ original' = IF original = 0 THEN requested ELSE original
  /\ operation' = "declare"
  /\ UNCHANGED <<bytes, phase, beforePhase>>

Append ==
  /\ phase = "active"
  /\ bytes < 3
  /\ IF total # 0 /\ bytes = total
      THEN /\ phase' = "cancelled" /\ bytes' = 0
      ELSE /\ phase' = phase /\ bytes' = bytes + 1
  /\ operation' = "append"
  /\ UNCHANGED <<total, original, beforePhase>>

Finish ==
  /\ phase = "active"
  /\ IF total = 0 \/ bytes = total
      THEN /\ phase' = "final" /\ bytes' = bytes
      ELSE /\ phase' = "cancelled" /\ bytes' = 0
  /\ operation' = "finish"
  /\ UNCHANGED <<total, original, beforePhase>>

Next == Probe \/ Declare \/ Append \/ Finish
Spec == Init /\ [][Next]_vars

DeclaredTotalStable == total = original
ProbePreservesPhase == operation = "probe" => phase = beforePhase
ProbePreservesState == [][operation' = "probe" => UNCHANGED <<total, original, bytes, phase>>]_vars
TerminalSize == (phase = "final" /\ total # 0) => bytes = total
TerminalBytes == phase = "cancelled" => bytes = 0

=============================================================================
