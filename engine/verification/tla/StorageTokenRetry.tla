---- MODULE StorageTokenRetry ----
EXTENDS Naturals
CONSTANTS Replay, AcceptDifferent
VARIABLES retry, token, generation, status, request
vars == <<retry, token, generation, status, request>>
Init == /\ retry = FALSE /\ token = 0 /\ generation = 0 /\ status = 0 /\ request = 0
Upload(t) ==
  /\ retry' = (generation # 0)
  /\ request' = t
  /\ IF generation = 0
        THEN /\ token' = t /\ generation' = 1 /\ status' = 200
        ELSE IF token = t /\ t # 0
                THEN /\ status' = 200 /\ UNCHANGED token
                     /\ generation' = IF Replay THEN generation ELSE 2
                ELSE /\ status' = (IF AcceptDifferent /\ t # token THEN 200 ELSE 412) /\ UNCHANGED <<token, generation>>
Next == \E t \in 0..2 : Upload(t)
Spec == Init /\ [][Next]_vars
SingleGeneration == generation <= 1
Refusal == retry => ((status = 412) <=> (request = 0 \/ request # token))
====
