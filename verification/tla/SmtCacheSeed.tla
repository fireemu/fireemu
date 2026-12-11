----------------------------- MODULE SmtCacheSeed -----------------------------
EXTENDS FiniteSets, Naturals
CONSTANT Fault
Importers == {"first", "second"}
VARIABLES receipt, keyMatches, forced, hadLocal, current, tried, published
vars == <<receipt, keyMatches, forced, hadLocal, current, tried, published>>

Init ==
  /\ receipt \in {"valid", "malformed", "missing", "symlink"}
  /\ keyMatches \in BOOLEAN
  /\ forced \in BOOLEAN
  /\ hadLocal \in BOOLEAN
  /\ current = IF hadLocal THEN "local" ELSE "empty"
  /\ tried = {} /\ published = {}

Eligible == receipt = "valid" /\ keyMatches /\ ~forced
CanImport == IF Fault = "wrong-key" THEN receipt = "valid" /\ ~forced ELSE Eligible

Try(i) ==
  /\ i \notin tried
  /\ tried' = tried \cup {i}
  /\ IF CanImport /\ (current = "empty" \/ Fault = "clobber")
        THEN /\ current' = i
             /\ published' = published \cup {i}
        ELSE UNCHANGED <<current, published>>
  /\ UNCHANGED <<receipt, keyMatches, forced, hadLocal>>

Next == (\E i \in Importers : Try(i)) \/ (tried = Importers /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ (\A i \in Importers : WF_vars(Try(i)))
OnlyMatchingEvidence == current \in Importers => Eligible
KeepsExisting == hadLocal => current = "local"
SinglePublication == Cardinality(published) <= 1
Finished == <> (tried = Importers)
=============================================================================
