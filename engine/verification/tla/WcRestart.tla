---- MODULE WcRestart ----
CONSTANT CheckBoot
VARIABLES boot, issued, valid, outcome
Init == /\ boot = 0 /\ issued = 0 /\ valid = TRUE /\ outcome = "pending"
Next == \/ /\ outcome = "pending"
           /\ boot' = 1
           /\ UNCHANGED <<issued, valid, outcome>>
        \/ /\ outcome = "pending"
           /\ valid' = FALSE
           /\ UNCHANGED <<boot, issued, outcome>>
        \/ /\ outcome = "pending"
           /\ outcome' = IF ~valid THEN "refuse"
                          ELSE IF CheckBoot /\ issued # boot THEN "reset" ELSE "skip"
           /\ UNCHANGED <<boot, issued, valid>>
        \/ /\ outcome # "pending"
           /\ issued' = boot /\ valid' = TRUE /\ outcome' = "pending"
           /\ UNCHANGED boot
SafeResume == /\ (outcome = "skip" => valid /\ issued = boot)
              /\ (outcome = "reset" => valid /\ issued # boot)
              /\ (outcome = "refuse" => ~valid)
====
