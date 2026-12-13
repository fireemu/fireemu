------------------------ MODULE UiDatabaseDiscovery ------------------------
EXTENDS Naturals
VARIABLES phase, current, member, listing, replies, slot, saved, pending
vars == <<phase, current, member, listing, replies, slot, saved, pending>>
Init ==
  /\ phase = "discover"
  /\ current = TRUE
  /\ member \in BOOLEAN
  /\ listing \in BOOLEAN
  /\ replies = 0
  /\ slot = 1 /\ saved = 0 /\ pending = FALSE

Expire ==
  /\ phase = "discover" /\ current
  /\ current' = FALSE
  /\ UNCHANGED <<phase, member, listing, replies, slot, saved, pending>>

Discovered ==
  /\ phase = "discover"
  /\ IF current /\ member /\ ~listing
        THEN /\ phase' = "forward" /\ UNCHANGED replies
        ELSE /\ phase' = "done" /\ replies' = replies + 1
  /\ UNCHANGED <<current, member, listing, slot, saved, pending>>

Finish ==
  /\ phase \in {"discover", "forward"}
  /\ phase' = "done"
  /\ replies' \in {replies, replies + 1}
  /\ UNCHANGED <<current, member, listing, slot, saved, pending>>

(* Both normal completion and failure can dispatch another request during reply. *)
Detach ==
  /\ phase = "done" /\ slot = 1
  /\ saved' = slot /\ slot' = 0
  /\ UNCHANGED <<phase, current, member, listing, replies, pending>>

Reply ==
  /\ saved = 1 /\ slot = 0 /\ replies = 1
  /\ slot' = 2 /\ pending' = TRUE
  /\ UNCHANGED <<phase, current, member, listing, replies, saved>>

Release ==
  /\ saved = 1
  /\ slot' = IF slot = saved THEN 0 ELSE slot
  /\ saved' = 0
  /\ UNCHANGED <<phase, current, member, listing, replies, pending>>

Next == Expire \/ Discovered \/ Finish \/ Detach \/ Reply \/ Release
        \/ (phase = "done" /\ slot # 1 /\ saved = 0 /\ UNCHANGED vars)
Preserved == pending => slot = 2
Spec == Init /\ [][Next]_vars
Scoped == phase = "forward" => current /\ member /\ ~listing
Once == replies <= 1 /\ (phase # "done" => replies = 0)
=============================================================================
