---- MODULE RtdbRulesReset ----
CONSTANT Leak
VARIABLES configured, runtime, saved, expected
Effective == IF runtime = "none" THEN configured ELSE runtime
Init == /\ configured = "deny" /\ runtime = "none" /\ saved = "deny" /\ expected = "deny"
Reload(v) == /\ configured' = v /\ runtime' = "none" /\ expected' = v /\ UNCHANGED saved
Put(v) == /\ runtime' = v /\ expected' = v /\ UNCHANGED <<configured, saved>>
Capture == /\ saved' = Effective /\ UNCHANGED <<configured, runtime, expected>>
Restore == /\ runtime' = saved /\ expected' = saved /\ UNCHANGED <<configured, saved>>
Reset == /\ runtime' = IF Leak THEN runtime ELSE "none"
         /\ expected' = configured /\ UNCHANGED <<configured, saved>>
Next == Capture \/ Restore \/ Reset \/ (\E v \in {"allow", "deny"} : Reload(v) \/ Put(v))
CorrectRules == Effective = expected
====
