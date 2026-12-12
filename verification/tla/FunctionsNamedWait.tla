------------------------- MODULE FunctionsNamedWait -------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES target, registered, initial, retained, phase, active, pushes, include, answer
vars == <<target, registered, initial, retained, phase, active, pushes, include, answer>>

Projects == {"a", "b", "default"}
Owners == SUBSET {"a", "b"}
Select(reg) == IF target = "default" THEN Projects \ reg ELSE {target}
Expected == Select(initial)
Init == /\ initial \in Owners /\ registered = initial
        /\ target \in initial \cup {"default"}
        /\ active \in BOOLEAN /\ pushes \in SUBSET Projects /\ include \in BOOLEAN
        /\ phase = "request" /\ retained = {} /\ answer = "none"

Idle(scope, shared) ==
  /\ (~active \/ (~shared /\ target # "default"))
  /\ (~include \/ scope \cap pushes = {})

Start == /\ phase = "request"
         /\ retained' = Select(registered)
         /\ phase' = IF Idle(Select(registered), FALSE) THEN "reply" ELSE "paused"
         /\ answer' = IF phase' = "reply" THEN "idle" ELSE "none"
         /\ UNCHANGED <<target, registered, initial, active, pushes, include>>
Change == /\ phase = "paused"
          /\ registered' \in Owners
          /\ active' \in BOOLEAN
          /\ pushes' \in SUBSET Projects
          /\ phase' = "resume"
          /\ UNCHANGED <<target, initial, retained, include, answer>>
Finish == /\ phase = "resume"
          /\ LET scope == IF Fault = "live" THEN Select(registered) ELSE retained
             IN answer' = IF Idle(scope, Fault = "shared") THEN "idle" ELSE "timeout"
          /\ phase' = "reply"
          /\ retained' = {}
          /\ UNCHANGED <<target, registered, initial, active, pushes, include>>
Next == Start \/ Change \/ Finish \/ (phase = "reply" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Start \/ Change \/ Finish)
Frozen == phase \in {"paused", "resume"} => retained = Expected
Settled == phase = "reply" => ((answer = "idle") = Idle(Expected, FALSE))
Complete == <> (phase = "reply")
=============================================================================
