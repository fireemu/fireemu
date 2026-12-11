-------------------------------- MODULE RtdbSsePost --------------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES phase, id, relation, result, commits, events

vars == <<phase, id, relation, result, commits, events>>
Relations == {"direct", "nested", "equal", "foreign", "ancestorEqual", "ancestorChanged"}
Results == {"ok", "echoFailure", "denied", "limit", "allocation"}
Success == {"ok", "echoFailure"}
MaxPushes == 2
EventPath(count, scope) ==
  CASE scope = "ancestorChanged" -> <<"root">>
    [] scope = "nested" -> <<"nested", count>>
    [] OTHER -> <<"child", count>>
Expected == [push |-> id, path |-> EventPath(id, relation)]
Related == relation \in {"direct", "nested", "equal", "ancestorChanged"}
Elements(seq) == {seq[i] : i \in DOMAIN seq}

Init ==
  /\ phase = "idle"
  /\ id = 0
  /\ relation = "foreign"
  /\ result = "denied"
  /\ commits = <<>>
  /\ events = <<>>

Prepare(scope, outcome) ==
  /\ phase = "idle"
  /\ id < MaxPushes
  /\ id' = id + 1
  /\ relation' = scope
  /\ result' = outcome
  /\ phase' = "prepared"
  /\ UNCHANGED <<commits, events>>

Commit ==
  /\ phase = "prepared"
  /\ result \in Success
  /\ phase' = "committed"
  /\ commits' = IF Related THEN Append(commits, Expected) ELSE commits
  /\ UNCHANGED <<id, relation, result, events>>

Refuse ==
  /\ phase = "prepared"
  /\ result \notin Success
  /\ phase' = "idle"
  /\ events' = IF Fault = "refusal" /\ Related THEN Append(events, Expected) ELSE events
  /\ UNCHANGED <<id, relation, result, commits>>

Publish ==
  /\ phase = "committed"
  /\ phase' = "published"
  /\ LET event == IF Fault = "wrongChild" THEN [push |-> id, path |-> EventPath(id + 1, relation)] ELSE Expected
     IN events' =
       CASE ~Related -> events
         [] Fault = "duplicate" -> Append(Append(events, event), event)
         [] Fault = "lostOnEcho" /\ result = "echoFailure" -> events
         [] OTHER -> Append(events, event)
  /\ UNCHANGED <<id, relation, result, commits>>

Answer ==
  /\ phase = "published"
  /\ phase' = "idle"
  /\ UNCHANGED <<id, relation, result, commits, events>>

Next ==
  \/ \E scope \in Relations, resultCode \in Results : Prepare(scope, resultCode)
  \/ Commit
  \/ Refuse
  \/ Publish
  \/ Answer
  \/ /\ phase = "idle"
     /\ id = MaxPushes
     /\ UNCHANGED vars

OnlyCommitted == \A event \in Elements(events) : \E commit \in Elements(commits) : event.push = commit.push
ExactChild == \A event \in Elements(events), commit \in Elements(commits) : event.push = commit.push => event.path = commit.path
ExactlyOnce == \A i, j \in DOMAIN events : i # j => events[i].push # events[j].push
BeforeAnswer == phase \in {"published", "idle"} => events = commits
=============================================================================
