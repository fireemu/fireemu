---- MODULE DatabaseAdmission ----
EXTENDS Naturals
VARIABLES writes, events, floor, phase, strict, over, full, staged
vars == <<writes, events, floor, phase, strict, over, full, staged>>
Init == /\ writes = 0 /\ events = 0 /\ floor = 0 /\ staged = 0
        /\ phase = "idle" /\ strict = FALSE /\ over = FALSE /\ full = FALSE
Begin == /\ phase = "idle" /\ writes < 4
         /\ phase' = "stage" /\ strict' \in BOOLEAN /\ over' \in BOOLEAN /\ full' \in BOOLEAN
         /\ UNCHANGED <<writes, events, floor, staged>>
Refused == full \/ (strict /\ over)
Stage == /\ phase = "stage"
         /\ staged' = IF strict /\ over THEN 0 ELSE IF full THEN 1 ELSE 2
         /\ phase' = "resolve"
         /\ UNCHANGED <<writes, events, floor, strict, over, full>>
Resolve == /\ phase = "resolve" /\ phase' = "idle" /\ staged' = 0
           /\ UNCHANGED <<strict, over, full>>
           /\ IF staged < 2 THEN UNCHANGED <<writes, events, floor>>
              ELSE /\ writes' = writes + 1 /\ events' = events + staged
                   /\ floor' = IF writes >= 2 THEN writes - 1 ELSE 0
Next == Begin \/ Stage \/ Resolve \/ (writes = 4 /\ UNCHANGED vars)
Safe == /\ 2 * writes = events /\ floor <= writes /\ writes <= floor + 2
        /\ (phase = "resolve" => (Refused <=> staged < 2))
        /\ (phase = "idle" => staged = 0)
====
