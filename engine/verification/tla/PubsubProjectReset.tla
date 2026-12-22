------------------------- MODULE PubsubProjectReset -------------------------
(* A single event-loop turn owns the registry while committing a prepared reset.
   Model one local or cross-project subscription, its backlog, and four owner indexes. *)
CONSTANT Fault
VARIABLES op, phase, named, owner, source, topics, snapshots, cursors, sub, linked, backlog, pending

vars == <<op, phase, named, owner, source, topics, snapshots, cursors, sub, linked, backlog, pending>>
Projects == {"default", "target", "peer", "extra"}
Ops == {"create", "delete", "named", "default", "duplicate", "unknown"}
NamedAtStart == IF op = "create" THEN {"peer"} ELSE {"target", "peer"}
Eligible == op \notin {"duplicate", "unknown"}

Init ==
  /\ op \in Ops
  /\ owner \in Projects
  /\ source \in Projects
  /\ pending \in BOOLEAN
  /\ phase = "start"
  /\ named = NamedAtStart
  /\ topics = Projects
  /\ snapshots = Projects
  /\ cursors = Projects
  /\ sub = TRUE
  /\ linked = TRUE
  /\ backlog = pending

Reject ==
  /\ phase = "start"
  /\ phase' = "refused"
  /\ UNCHANGED <<op, named, owner, source, topics, snapshots, cursors, sub, linked, backlog, pending>>

(* Ownership changes only after preparation succeeds. Deletion has a saved project id. *)
Prepare ==
  /\ phase = "start"
  /\ Eligible
  /\ phase' = "commit"
  /\ named' = CASE op = "delete" -> named \ {"target"}
                  [] op = "create" -> named \cup {"target"}
                  [] OTHER -> named
  /\ UNCHANGED <<op, owner, source, topics, snapshots, cursors, sub, linked, backlog, pending>>

Sweep ==
  /\ phase = "commit"
  /\ phase' = "done"
  /\ LET removed == IF op # "default" THEN {"target"}
                    ELSE IF Fault = "scope" THEN {"default"} ELSE Projects \ named
     IN /\ topics' = topics \ removed
        /\ snapshots' = IF Fault = "partial" THEN snapshots ELSE snapshots \ removed
        /\ cursors' = cursors \ removed
        /\ sub' = (owner \notin removed)
        /\ linked' = (sub' /\ (Fault = "links" \/ source \notin removed))
        /\ backlog' = (sub' /\ pending)
  /\ UNCHANGED <<op, named, owner, source, pending>>

Recreate ==
  /\ phase = "done"
  /\ phase' = "recreated"
  /\ topics' = topics \cup {source}
  /\ UNCHANGED <<op, named, owner, source, snapshots, cursors, sub, linked, backlog, pending>>

Next == Reject \/ Prepare \/ Sweep \/ Recreate \/ (phase \in {"refused", "recreated"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

(* The default route must also remove unregistered projects, while keeping both named projects. *)
Removed == IF phase \notin {"done", "recreated"} THEN {}
           ELSE IF op = "default" THEN {"default", "extra"} ELSE {"target"}
Scope == /\ topics = (Projects \ Removed) \cup (IF phase = "recreated" THEN {source} ELSE {})
         /\ sub = (owner \notin Removed)
         /\ backlog = (pending /\ sub)
         /\ (phase = "refused" => named = NamedAtStart)
         /\ (phase \in {"done", "recreated"} => Eligible)
Whole == /\ snapshots = Projects \ Removed
         /\ cursors = snapshots
Attachments == linked = (sub /\ source \notin Removed)
=============================================================================
