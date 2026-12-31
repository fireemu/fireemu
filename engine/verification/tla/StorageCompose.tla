---- MODULE StorageCompose ----
CONSTANT Fault
VARIABLES phase, sources, blocked, request, removed, staged, committed
vars == <<phase, sources, blocked, request, removed, staged, committed>>
Dst == "destination"
Names == {"a", "b", Dst, "destination-old"}
Targets == IF request THEN sources \ {Dst} ELSE {}
Allowed == (Targets \cup {Dst}) \cap blocked = {}
Init == /\ phase = "ready" /\ sources \in {Names, Names \ {Dst}}
        /\ blocked \in SUBSET Names /\ request \in BOOLEAN
        /\ removed = {} /\ staged = {} /\ committed = {}
Write == /\ phase = "ready" /\ (Allowed \/ Fault = "early")
         /\ phase' = "writing" /\ staged' = {"finalize"}
         /\ UNCHANGED <<removed, committed>>
Delete == /\ phase = "writing"
          /\ \E s \in (IF Fault = "self" /\ request THEN sources ELSE Targets) \ removed :
                /\ removed' = removed \cup {s} /\ staged' = staged \cup {s}
          /\ committed' = IF Fault = "publish" THEN staged ELSE committed
          /\ UNCHANGED phase
Abort == /\ phase = "writing" /\ removed # Targets /\ phase' = "aborted"
         /\ removed' = IF Fault = "rollback" THEN removed ELSE {}
         /\ staged' = {} /\ UNCHANGED committed
Commit == /\ phase = "writing" /\ removed = Targets /\ phase' = "done"
          /\ committed' = staged /\ staged' = {} /\ UNCHANGED removed
Next == /\ UNCHANGED <<sources, blocked, request>>
        /\ (Write \/ Delete \/ Abort \/ Commit \/ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Protected == /\ (phase # "ready" => Allowed)
             /\ removed \subseteq Targets
             /\ (phase = "aborted" => removed = {})
             /\ staged = (IF phase = "writing" THEN removed \cup {"finalize"} ELSE {})
             /\ committed = (IF phase = "done" THEN Targets \cup {"finalize"} ELSE {})
             /\ (phase = "done" => removed = Targets)
====
