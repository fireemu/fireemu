---- MODULE FunctionsEventScaling ----
EXTENDS Naturals, FiniteSets

CONSTANT Bug

Owners == {"A", "B"}
Jobs == 1..5
Own(j) == IF j = 5 THEN "B" ELSE "A"
Other(o) == IF o = "A" THEN "B" ELSE "A"
Cap == 3

VARIABLES st, mode, mi, next, reloaded, started,
          turnOK, burst

vars == <<st, mode, mi, next, reloaded, started,
          turnOK, burst>>

Live(o) ==
  {j \in Jobs : Own(j) = o /\ st[j] = "run"}

Late(o) ==
  {j \in Jobs : Own(j) = o /\ st[j] = "late"}

Occ(o) ==
  Cardinality(Live(o)) + Cardinality(Late(o))

Busy ==
  {j \in Jobs : st[j] \in {"run", "late"}}

Expected(o) ==
  IF mode = "scaled" THEN mi[o] ELSE 1

Actual(o) ==
  IF Bug = "scale_in_production" THEN mi[o]
  ELSE IF mode = "production" THEN 1
  ELSE IF Bug = "stale_limit" /\ o = "A" THEN 3
  ELSE mi[o]

Counted(o) ==
  Cardinality(Live(o)) +
  (IF Bug = "ignore_late" THEN 0
   ELSE Cardinality(Late(o)))

Ready(j) ==
  /\ st[j] = "pending"
  /\ Cardinality(Busy) < Cap
  /\ Counted(Own(j)) < Actual(Own(j))

OwnerReady(o) ==
  \E j \in Jobs : Own(j) = o /\ Ready(j)

ExpectedTurn(o) ==
  next = o \/ ~OwnerReady(Other(o))

Turn(o) ==
  Bug = "no_turn" \/ ExpectedTurn(o)

Init ==
  /\ st = [j \in Jobs |-> "pending"]
  /\ mode \in {"scaled","production"}
  /\ burst \in BOOLEAN /\ (burst => mode = "scaled")
  /\ mi = [o \in Owners |-> IF o = "A" THEN 3 ELSE 1]
  /\ next = "A" /\ reloaded = FALSE /\ started = "none" /\ turnOK = TRUE

TypeOK ==
  /\ st \in [Jobs -> {"pending","run","late","done"}]
  /\ mode \in {"scaled","production"}
  /\ burst \in BOOLEAN /\ (burst => mode = "scaled")
  /\ mi \in [Owners -> 1..3] /\ mi["B"] = 1
  /\ reloaded \in BOOLEAN /\ mi["A"] = (IF reloaded THEN 1 ELSE 3)
  /\ next \in Owners /\ started \in Owners \cup {"none"} /\ turnOK \in BOOLEAN

Start(j) ==
  /\ Ready(j) /\ Turn(Own(j))
  /\ st' = [st EXCEPT ![j] = "run"]
  /\ next' = Other(Own(j)) /\ started' = Own(j)
  /\ turnOK' = ExpectedTurn(Own(j))
  /\ UNCHANGED <<mode, mi, reloaded, burst>>

Advance(j, target) ==
  /\ ~burst \/ reloaded \/ Own(j) = "B"
  /\ st' = [st EXCEPT ![j] = target]
  /\ started' = "none"
  /\ UNCHANGED <<mode, mi, next, reloaded, turnOK, burst>>

Expire(j) == st[j] = "run" /\ Advance(j, "late")
End(j) == j \in Busy /\ Advance(j, "done")

Reload ==
  /\ ~reloaded /\ (~burst \/ Cardinality(Live("A")) = 3)
  /\ mi' = [mi EXCEPT !["A"] = 1]
  /\ next' = "A" /\ reloaded' = TRUE /\ started' = "none"
  /\ UNCHANGED <<st, mode, turnOK, burst>>

Done == (\A j \in Jobs : st[j] = "done") /\ UNCHANGED vars

Next ==
  \/ \E j \in Jobs : Start(j)
  \/ \E j \in Jobs : End(j)
  \/ \E j \in Jobs : Expire(j)
  \/ Reload
  \/ Done

Spec ==
  /\ Init
  /\ [][Next]_vars
  /\ WF_vars(Reload)
  /\ \A j \in Jobs :
       /\ WF_vars(Start(j))
       /\ WF_vars(End(j))

AdmitBound ==
  IF started = "none" THEN TRUE ELSE Occ(started) <= Expected(started)

CapOK ==
  Cardinality(Busy) <= Cap

TurnOK ==
  turnOK

Reaches ==
  burst => <>(Cardinality(Live("A")) = 3 /\ ~reloaded)

Drains ==
  <>(\A j \in Jobs : st[j] = "done")
====
