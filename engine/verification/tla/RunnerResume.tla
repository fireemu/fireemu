---- MODULE RunnerResume ----
EXTENDS Naturals
CONSTANT Resume
VARIABLES crashes, age, edited, phase
vars == <<crashes, age, edited, phase>>
Init == crashes = 0 /\ age = 0 /\ edited = FALSE /\ phase = "running"
Due == edited \/ age = 30
Tick == /\ phase = "paused"
        /\ ~Due
        /\ age' = age + 1
        /\ UNCHANGED <<crashes, phase, edited>>
Edit == /\ phase = "paused" /\ ~Due /\ edited' = TRUE
        /\ UNCHANGED <<crashes, phase, age>>
Restart == /\ phase = "paused" /\ Due
           /\ phase' = IF Resume THEN "recovered" ELSE "stuck"
           /\ crashes' = IF Resume THEN 0 ELSE crashes
           /\ UNCHANGED <<age, edited>>
Crash == /\ phase = "running"
         /\ crashes' = crashes + 1
         /\ phase' = IF crashes' = 6 THEN "paused" ELSE "running"
         /\ UNCHANGED <<age, edited>>
Next == Crash \/ Tick \/ Edit \/ Restart \/ (phase \in {"recovered","stuck"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Tick) /\ WF_vars(Restart)
Safe == (phase = "recovered" => Due /\ crashes = 0) /\ (phase = "paused" => crashes = 6)
Resumed == phase # "stuck"
Progress == (phase = "paused") ~> (phase = "recovered")
====
