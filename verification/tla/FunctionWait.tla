---- MODULE FunctionWait ----
EXTENDS Naturals
VARIABLES phase, remaining, result
vars == <<phase, remaining, result>>
Init == phase = "pending" /\ remaining = 3 /\ result = "waiting"
Poll == /\ result = "waiting"
        /\ remaining > 0
        /\ remaining' = remaining - 1
        /\ phase' \in {"pending", "complete", "failed"}
        /\ result' = CASE phase' = "complete" -> "pass"
                        [] phase' = "failed" -> "fail"
                        [] remaining' = 0 -> "timeout"
                        [] OTHER -> "waiting"
Next == Poll \/ (result # "waiting" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Poll)
Confirmed == (result = "pass") <=> (phase = "complete")
Bounded == result = "waiting" => remaining > 0
Terminates == <>(result # "waiting")
====
