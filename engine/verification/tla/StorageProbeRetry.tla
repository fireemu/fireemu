---- MODULE StorageProbeRetry ----
EXTENDS Naturals
CONSTANT Restore
VARIABLES phase, received, declared, used, status
vars == <<phase, received, declared, used, status>>
Init == /\ phase = "probe" /\ received = 5 /\ declared = 0
        /\ used = 4 /\ status = 308
Probe == /\ phase \in {"probe", "retry"}
         /\ UNCHANGED received
         /\ IF declared # 0
               THEN /\ status' = 308 /\ phase' = "done" /\ UNCHANGED <<declared, used>>
               ELSE IF used + received > 8
                       THEN /\ status' = 402 /\ phase' = "delete"
                            /\ declared' = IF Restore THEN declared ELSE received
                            /\ UNCHANGED used
                       ELSE /\ status' = 200 /\ phase' = "done"
                            /\ declared' = received /\ used' = used + received
Release == /\ phase = "delete" /\ used' = 0 /\ phase' = "retry"
           /\ UNCHANGED <<received, declared, status>>
Next == Probe \/ Release \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
RetryCommits == phase = "done" => status = 200 /\ used = 5 /\ declared = received
====
