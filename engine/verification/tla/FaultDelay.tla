---- MODULE FaultDelay ----
EXTENDS Naturals
CONSTANT Bug
VARIABLES first, second, background, failed, phase, delay, clock, history, commit
inputs == <<first, second, background, failed>>
vars == <<inputs, phase, delay, clock, history, commit>>

\* Small unsigned and signed limits stand for UINT64_MAX and INT64_MAX.
Sum == first + second
Saturated == IF Sum > 7 THEN 7 ELSE Sum
Expected == IF background \/ failed \/ Sum > 3 THEN 0 ELSE Sum

Init == /\ first \in 0..5 /\ second \in 0..5
        /\ background \in BOOLEAN /\ failed \in BOOLEAN
        /\ phase = "plan" /\ delay = 0 /\ clock = 1 /\ history = <<>> /\ commit = 0

Plan == /\ phase = "plan"
        /\ delay' = IF background THEN second ELSE IF Bug = "wrap" THEN Sum % 8 ELSE Saturated
        /\ phase' = "apply"
        /\ UNCHANGED <<inputs, clock, history, commit>>

Apply == /\ phase = "apply"
         /\ clock' = IF background \/ failed \/ delay > 3 THEN clock ELSE clock + delay
         /\ history' = <<clock, clock'>>
         /\ commit' = IF Bug = "stale" THEN clock ELSE clock'
         /\ phase' = IF background THEN "held" ELSE "retry"
         /\ UNCHANGED <<inputs, delay>>

Retry == /\ phase = "retry"
         /\ clock' = IF Bug = "repeat" THEN clock + Expected ELSE clock
         /\ phase' = "done"
         /\ UNCHANGED <<inputs, delay, history, commit>>

Next == Plan \/ Apply \/ Retry \/ (phase \in {"held", "done"} /\ UNCHANGED vars)

Adopted == phase \in {"plan", "apply"} \/
           /\ history = <<1, 1 + Expected>>
           /\ clock = history[2]
           /\ commit = clock
           /\ (phase = "held") = background
           /\ delay = IF background THEN second ELSE Saturated
====
