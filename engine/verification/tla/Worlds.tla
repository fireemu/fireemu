---- MODULE Worlds ----
EXTENDS FiniteSets
CONSTANT ExcludeNamed
VARIABLES named, data, saved, locked, safe
P == {"default", "a", "b"}
vars == <<named, data, saved, locked, safe>>
Init == named = {"b"} /\ data = P /\ saved = {} /\ locked = P /\ safe = TRUE

Capture == /\ saved' = data \ named
           /\ UNCHANGED <<named, data, locked, safe>>

Default(restore) ==
  LET selected == IF ExcludeNamed THEN P \ named ELSE P
  IN /\ data' = (data \ selected) \cup (IF restore THEN saved \cap selected ELSE {})
     /\ safe' = (data' \cap named = data \cap named)
     /\ UNCHANGED <<named, saved, locked>>

Project(p, op) ==
  /\ (op = "create") = (p \notin named)
  /\ named' = IF op = "delete" THEN named \ {p} ELSE named \cup {p}
  /\ data' = data \ {p}
  /\ locked' = IF op = "delete" THEN locked \ {p} ELSE locked
  /\ safe' = /\ data' \ {p} = data \ {p}
             /\ locked' \ {p} = locked \ {p}
             /\ op # "delete" => locked' = locked
  /\ UNCHANGED saved

Next ==
  \/ Capture
  \/ /\ data' = P /\ UNCHANGED <<named, saved, locked, safe>>
  \/ \E restore \in BOOLEAN: Default(restore)
  \/ \E p \in P \ {"default"}, op \in {"create", "reset", "delete"}: Project(p, op)
Isolation == safe /\ "default" \in locked
====
