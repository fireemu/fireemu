----------------------------- MODULE ListenIds -----------------------------
EXTENDS Integers, FiniteSets

CONSTANT Fault
VARIABLES active, assigned, strict, reply, prior, priorAssigned, requested, chosen, missing
vars == <<active, assigned, strict, reply, prior, priorAssigned, requested, chosen, missing>>
Limit == 3
Ids == 1..(Limit + 1)

Init ==
  /\ active = {} /\ assigned = {} /\ strict \in BOOLEAN
  /\ prior = {} /\ priorAssigned = {}
  /\ reply = "idle" /\ requested = 0 /\ chosen = 0 /\ missing = FALSE

Open == reply \notin {"negative", "mixed", "full"}
Record(id) ==
  /\ Open /\ requested' = id
  /\ prior' = active /\ priorAssigned' = assigned /\ UNCHANGED strict

Pick ==
  CHOOSE i \in Ids \ active : \A j \in Ids \ active : IF Fault = "highest" THEN i >= j ELSE i <= j

Add(id, badType) ==
  /\ Record(id)
  /\ missing' = badType
  /\ chosen' = IF id = 0 THEN Pick ELSE id
  /\ reply' = CASE id < 0 -> "negative"
                  [] OTHER -> IF id > 0 /\ strict /\ assigned # {} THEN "mixed"
                               ELSE IF chosen' \in active THEN "duplicate"
                               ELSE IF Cardinality(active) = Limit THEN "full"
                               ELSE IF badType THEN "missing"
                               ELSE "added"
  /\ active' = IF reply' = "added" THEN active \cup {chosen'} ELSE active
  /\ assigned' = IF reply' = "added" /\ id = 0 THEN assigned \cup {chosen'} ELSE assigned

Remove(id) ==
  /\ Record(id) /\ chosen' = id /\ missing' = FALSE /\ reply' = "removed"
  /\ active' = active \ {id}
  /\ assigned' = IF Fault = "forget" THEN {} ELSE assigned \ {id}

Next ==
  \/ \E id \in (-1)..(Limit + 1), badType \in BOOLEAN : Add(id, badType)
  \/ \E id \in Ids : Remove(id)
  \/ ~Open /\ UNCHANGED vars

Bounded == Cardinality(active) <= Limit /\ active \subseteq Ids /\ assigned \subseteq active
FirstFree ==
  (requested = 0 /\ reply \in {"added", "missing"}) =>
    (chosen \in Ids \ prior /\ 1..(chosen - 1) \subseteq prior)
Ownership ==
  /\ reply = "removed" => (assigned = priorAssigned \ {chosen} /\ active = prior \ {chosen})
  /\ reply = "added" => (active = prior \cup {chosen} /\ chosen \notin prior /\
        assigned = IF requested = 0 THEN priorAssigned \cup {chosen} ELSE priorAssigned)
  /\ reply \notin {"added", "removed"} => (active = prior /\ assigned = priorAssigned)
Priorities ==
  LET explicit == requested > 0
      mixed == explicit /\ strict /\ priorAssigned # {}
      valid == requested >= 0 /\ ~mixed
      duplicate == chosen \in prior
      full == Cardinality(prior) = Limit
  IN reply \notin {"idle", "removed"} =>
    /\ (reply = "negative") = (requested < 0)
    /\ (reply = "mixed") = mixed
    /\ (reply = "duplicate") = (valid /\ duplicate)
    /\ (reply = "full") = (valid /\ ~duplicate /\ full)
    /\ (reply = "missing") = (valid /\ ~duplicate /\ ~full /\ missing)
    /\ (reply = "added") = (valid /\ ~duplicate /\ ~full /\ ~missing)

Spec == Init /\ [][Next]_vars
=============================================================================
