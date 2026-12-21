---- MODULE PublicRestGroups ----
EXTENDS FiniteSets
CONSTANT AnySuccess
VARIABLES built, done, passed
Groups == {"node", "rest"}
Init == /\ built = FALSE /\ done = {} /\ passed = {}
Build == /\ built' = TRUE /\ UNCHANGED <<done, passed>>
Finish(g) == /\ built /\ g \notin done /\ done' = done \cup {g}
             /\ passed' \in {passed, passed \cup {g}} /\ UNCHANGED built
Next == Build \/ (\E g \in Groups: Finish(g))
Accepted == IF AnySuccess THEN passed # {} ELSE passed = Groups
AllRequired == Accepted => (built /\ done = Groups /\ passed = Groups)
====
