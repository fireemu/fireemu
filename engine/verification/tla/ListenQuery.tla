------------------------------- MODULE ListenQuery -------------------------------
EXTENDS FiniteSets

CONSTANT Fault
VARIABLES db, scope, view, additions, deletions, previous
vars == <<db, scope, view, additions, deletions, previous>>

Docs == {"items/a", "other/b", "users/u/items/c"}
Scopes == {"root", "nested", "group", "direct", "all"}
Expected(s) ==
    CASE s = "root" -> {"items/a"}
      [] s = "nested" -> {"users/u/items/c"}
      [] s = "group" -> {"items/a", "users/u/items/c"}
      [] s = "direct" -> {"items/a", "other/b"}
      [] s = "all" -> Docs
      [] OTHER -> {}
Read(s, data) ==
    IF Fault = "widen" /\ s = "direct" THEN data ELSE data \cap Expected(s)

Init ==
    /\ db \in SUBSET Docs
    /\ scope = "closed"
    /\ view = {} /\ previous = {} /\ additions = {} /\ deletions = {}

Publish(s, data) ==
    /\ db' = data /\ scope' = s
    /\ previous' = view
    /\ view' = Read(s, data)
    /\ additions' = view' \ view
    /\ deletions' = view \ view'

Add == /\ scope = "closed" /\ \E s \in Scopes : Publish(s, db)
Write == \E d \in Docs : Publish(scope, IF d \in db THEN db \ {d} ELSE db \cup {d})
Remove ==
    /\ scope \in Scopes
    /\ scope' = "closed" /\ UNCHANGED db
    /\ view' = {} /\ previous' = {} /\ additions' = {} /\ deletions' = {}

Next == Add \/ Write \/ Remove
Spec == Init /\ [][Next]_vars
Scoped == view = db \cap Expected(scope)
Delta == /\ additions = view \ previous /\ deletions = previous \ view
         /\ (scope = "closed" => additions \cup deletions = {})
==================================================================================
