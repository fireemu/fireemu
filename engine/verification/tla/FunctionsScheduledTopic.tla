--------------------- MODULE FunctionsScheduledTopic ---------------------
EXTENDS Naturals, Sequences

VARIABLES strict, first, ordinary, jobs, index, topics, subscriptions, owned, phase, delivered
vars == <<strict, first, ordinary, jobs, index, topics, subscriptions, owned, phase, delivered>>
Schedule == IF strict THEN "regional" ELSE "local"
Ordinary == IF ordinary = "shared" THEN Schedule ELSE "other"

Init ==
  /\ strict \in BOOLEAN
  /\ first \in BOOLEAN
  /\ ordinary \in {"absent", "shared", "distinct"}
  /\ jobs \in {<<"schedule","trigger","schedule">>, <<"trigger","schedule","trigger">>}
  /\ index = 1
  /\ topics = {}
  /\ subscriptions = {}
  /\ owned = {}
  /\ phase = "plan"
  /\ delivered = {}

Current == IF jobs[index] = "schedule" THEN Schedule ELSE Ordinary

Plan ==
  /\ phase = "plan"
  /\ phase' = IF index > Len(jobs) THEN "ready"
              ELSE IF jobs[index] = "trigger"
                   THEN IF ordinary = "absent" THEN "advance" ELSE "subscribe"
              ELSE IF ~strict THEN "subscribe"
              ELSE IF first THEN "topic" ELSE "advance"
  /\ UNCHANGED <<strict, first, ordinary, jobs, index, topics, subscriptions, owned, delivered>>

Provision ==
  /\ phase \in {"topic", "subscribe"}
  /\ topics' = topics \cup {Current}
  /\ subscriptions' = IF phase = "subscribe" THEN subscriptions \cup {Current} ELSE subscriptions
  /\ phase' = IF phase = "subscribe" THEN "mark" ELSE "advance"
  /\ UNCHANGED <<strict, first, ordinary, jobs, index, owned, delivered>>

Mark ==
  /\ phase = "mark"
  /\ owned' = owned \cup {Current}
  /\ phase' = "advance"
  /\ UNCHANGED <<strict, first, ordinary, jobs, index, topics, subscriptions, delivered>>

Advance ==
  /\ phase = "advance"
  /\ index' = index + 1
  /\ phase' = "plan"
  /\ UNCHANGED <<strict, first, ordinary, jobs, topics, subscriptions, owned, delivered>>

Publish ==
  /\ phase = "ready"
  /\ delivered' = (subscriptions \cup {"control"}) \ owned
  /\ phase' = "published"
  /\ UNCHANGED <<strict, first, ordinary, jobs, index, topics, subscriptions, owned>>

Next == Plan \/ Provision \/ Mark \/ Advance \/ Publish \/ (phase = "published" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

UserTriggers == IF ordinary = "absent" THEN {} ELSE {Ordinary}
RequiredTopics == UserTriggers \cup (IF strict /\ ~first THEN {} ELSE {Schedule})
RequiredSubscriptions == UserTriggers \cup (IF strict THEN {} ELSE {"local"})
Inventory == phase = "ready" => (topics = RequiredTopics /\ subscriptions = RequiredSubscriptions /\ owned = subscriptions)
References == owned \subseteq subscriptions /\ subscriptions \subseteq topics
ControlOnly == phase = "published" => delivered = {"control"}
========================================================================
