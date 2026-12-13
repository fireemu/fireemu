------------------------ MODULE UiDatabaseDiscovery ------------------------
EXTENDS Naturals
VARIABLES phase, current, member, listing, replies
vars == <<phase, current, member, listing, replies>>
Init ==
  /\ phase = "discover"
  /\ current = TRUE
  /\ member \in BOOLEAN
  /\ listing \in BOOLEAN
  /\ replies = 0

Expire ==
  /\ phase = "discover" /\ current
  /\ current' = FALSE
  /\ UNCHANGED <<phase, member, listing, replies>>

Discovered ==
  /\ phase = "discover"
  /\ IF current /\ member /\ ~listing
        THEN /\ phase' = "forward" /\ UNCHANGED replies
        ELSE /\ phase' = "done" /\ replies' = replies + 1
  /\ UNCHANGED <<current, member, listing>>

Finish ==
  /\ phase \in {"discover", "forward"}
  /\ phase' = "done"
  /\ replies' \in {replies, replies + 1}
  /\ UNCHANGED <<current, member, listing>>

Next == Expire \/ Discovered \/ Finish \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Scoped == phase = "forward" => current /\ member /\ ~listing
Once == replies <= 1 /\ (phase # "done" => replies = 0)
=============================================================================
