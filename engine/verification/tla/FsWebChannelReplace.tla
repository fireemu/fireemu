---- MODULE FsWebChannelReplace ----
EXTENDS Naturals
CONSTANT Fault
VARIABLES generation, high, floor, token, result
vars == <<generation, high, floor, token, result>>
Init == /\ generation = 1 /\ high = 0 /\ floor = 0
        /\ token = 1 /\ result = "pending"
Read == /\ high < 4 /\ high' = high + 1
        /\ UNCHANGED <<generation, floor, token, result>>
Replace == /\ generation < 3 /\ generation' = generation + 1
           /\ floor' = IF Fault = "rewind" THEN 0 ELSE high + 1
           /\ UNCHANGED <<high, token, result>>
Resume == /\ generation > 1 /\ result = "pending"
          /\ result' = IF Fault = "reject" THEN "remove"
                        ELSE IF token = generation THEN "skip" ELSE "reset"
          /\ high' = floor
          /\ UNCHANGED <<generation, floor, token>>
Next == IF result # "pending" THEN UNCHANGED vars
        ELSE IF generation = 1 THEN Read \/ Replace ELSE Replace \/ Resume
Spec == Init /\ [][Next]_vars
Fresh == generation = 1 \/ result # "pending" \/ floor > high
Resync == result \in {"pending", "reset"}
====
