----------------------------- MODULE PubSubNamedFailures -----------------------------
EXTENDS Naturals

CONSTANT Attempts
VARIABLES phase, remaining, operation, fault, listener, retained, live, before, result

vars == <<phase, remaining, operation, fault, listener, retained, live, before, result>>

Image(treeData, pubsubData) == [trees |-> treeData, pubsub |-> pubsubData]
World(treeData, pubsubData, serial) == [trees |-> treeData, pubsub |-> pubsubData, serial |-> serial]

Init ==
  /\ phase = "idle"
  /\ remaining = Attempts
  /\ operation = "none"
  /\ fault = "none"
  /\ listener = FALSE
  /\ retained \in {Image("missing", "missing"), Image("original", "missing"), Image("original", "original")}
  /\ live = World("later", "later", 0)
  /\ before = [snapshot |-> retained, live |-> live]
  /\ result = "none"

Begin ==
  /\ phase = "idle"
  /\ remaining > 0
  /\ operation' \in {"capture", "restore"}
  /\ operation' = "restore" => retained.trees # "missing"
  /\ listener' \in BOOLEAN
  /\ fault' \in IF operation' = "capture" /\ listener'
                THEN {"none", "timeline", "pubsub"}
                ELSE IF operation' = "capture" THEN {"none", "timeline"} ELSE {"none"}
  /\ phase' = "timeline"
  /\ before' = [snapshot |-> retained, live |-> live]
  /\ result' = "pending"
  /\ UNCHANGED <<retained, live, remaining>>

Fail(reason) ==
  /\ phase' = "idle"
  /\ result' = reason
  /\ remaining' = remaining - 1
  /\ UNCHANGED <<retained, live>>

PrepareTimeline ==
  /\ phase = "timeline"
  /\ IF fault = "timeline"
     THEN Fail("timeline_failure")
     ELSE /\ phase' = IF (operation = "capture" /\ listener) \/ (operation = "restore" /\ retained.pubsub # "missing")
                       THEN "pubsub" ELSE "commit"
          /\ UNCHANGED <<retained, live, result, remaining>>
  /\ UNCHANGED <<operation, fault, listener, before>>

PreparePubSub ==
  /\ phase = "pubsub"
  /\ CASE ~listener -> Fail("listener_closed")
       [] fault = "pubsub" -> Fail("pubsub_oom")
       [] OTHER -> /\ phase' = "commit"
                   /\ UNCHANGED <<retained, live, result, remaining>>
  /\ UNCHANGED <<operation, fault, listener, before>>

Commit ==
  /\ phase = "commit"
  /\ IF operation = "capture"
     THEN /\ retained' = Image(live.trees, IF listener THEN live.pubsub ELSE "missing")
          /\ UNCHANGED live
     ELSE /\ live' = World(retained.trees, IF retained.pubsub # "missing" THEN retained.pubsub ELSE live.pubsub, live.serial + 1)
          /\ UNCHANGED retained
  /\ result' = "ok"
  /\ phase' = "idle"
  /\ remaining' = remaining - 1
  /\ UNCHANGED <<operation, fault, listener, before>>

Done == phase = "idle" /\ remaining = 0 /\ UNCHANGED vars

Next == Begin \/ PrepareTimeline \/ PreparePubSub \/ Commit \/ Done
Spec == Init /\ [][Next]_vars

PreserveOnFailure ==
  result \in {"timeline_failure", "pubsub_oom", "listener_closed"} =>
    /\ retained = before.snapshot
    /\ live = before.live

ReportFailure ==
  /\ (operation = "capture" /\ fault = "timeline") =>
       /\ phase # "pubsub"
       /\ phase = "idle" => result = "timeline_failure"
  /\ (operation = "capture" /\ fault = "pubsub" /\ phase = "idle") => result = "pubsub_oom"
  /\ (operation = "restore" /\ before.snapshot.pubsub # "missing" /\ ~listener /\ phase = "idle") =>
       result = "listener_closed"

PublishOnSuccess ==
  result = "ok" =>
    IF operation = "capture"
    THEN /\ retained = Image(before.live.trees, IF listener THEN before.live.pubsub ELSE "missing")
         /\ live = before.live
    ELSE /\ retained = before.snapshot
         /\ live = World(retained.trees, IF retained.pubsub # "missing" THEN retained.pubsub ELSE before.live.pubsub, before.live.serial + 1)
====================================================================================
