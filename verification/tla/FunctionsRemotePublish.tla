---- MODULE FunctionsRemotePublish ----
EXTENDS Naturals
CONSTANT Partial
VARIABLES enabled, valid, capacity, staged, visible, finished
Init == /\ enabled \in BOOLEAN /\ valid \in BOOLEAN /\ capacity \in 0..2
        /\ staged = 0 /\ visible = 0 /\ finished = FALSE
Stage == /\ ~finished /\ enabled /\ valid /\ staged < 2 /\ staged < capacity
         /\ staged' = staged + 1 /\ visible' = (IF Partial THEN staged' ELSE 0)
         /\ UNCHANGED <<enabled, valid, capacity, finished>>
Finish == /\ (~enabled \/ ~valid \/ staged = capacity \/ staged = 2 \/ finished)
          /\ visible' = (IF finished THEN visible ELSE IF staged = 2 THEN 2 ELSE 0)
          /\ finished' = TRUE /\ staged' = 0 /\ UNCHANGED <<enabled, valid, capacity>>
Next == Stage \/ Finish
Atomic == visible = (IF finished /\ enabled /\ valid /\ capacity = 2 THEN 2 ELSE 0)
====
