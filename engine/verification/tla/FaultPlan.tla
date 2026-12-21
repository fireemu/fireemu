---- MODULE FaultPlan ----
EXTENDS Naturals, Sequences
VARIABLES installed, calls, fired, dropped, live, allowed, saved
vars == <<installed, calls, fired, dropped, live, allowed, saved>>
state == <<installed, calls, fired, dropped>>
Init == /\ saved = <<>>
         /\ installed = FALSE /\ calls = 0 /\ fired = <<>> /\ dropped = 0
        /\ live = {} /\ allowed = {}
Reset == /\ installed' \in BOOLEAN /\ calls' = 0 /\ fired' = <<>> /\ dropped' = 0
         /\ UNCHANGED <<live, allowed>>
Decide == /\ installed /\ calls < 5 /\ calls' = calls + 1
          /\ fired' = Append(IF Len(fired) = 2 THEN Tail(fired) ELSE fired, calls')
          /\ dropped' = IF Len(fired) = 2 THEN dropped + 1 ELSE dropped
          /\ UNCHANGED <<installed, live, allowed>>
Resources == /\ live' \in SUBSET {1,2} /\ allowed' \in SUBSET {1,2}
             /\ UNCHANGED <<installed, calls, fired, dropped>>
Capture == /\ saved' = state /\ UNCHANGED <<installed, calls, fired, dropped, live, allowed>>
Restore == /\ saved # <<>> /\ installed' = saved[1] /\ calls' = saved[2] /\ fired' = saved[3] /\ dropped' = saved[4] /\ UNCHANGED <<saved, live, allowed>>
Delete == /\ saved' = <<>> /\ UNCHANGED <<installed, calls, fired, dropped, live, allowed>>
Next == ((Reset \/ Decide \/ Resources) /\ UNCHANGED saved) \/ Capture \/ Restore \/ Delete
Safe == /\ Len(fired) <= 2 /\ Len(fired) + dropped = calls
        /\ (installed \/ calls = 0)
        /\ (\A i \in 1..Len(fired): fired[i] = dropped + i)
        /\ ((live \ allowed = {} /\ allowed \ live = {}) <=> live = allowed)
====
