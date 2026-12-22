-------------------------- MODULE OidcRefreshAttributes --------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS AliasSameSecond, PublishOnFailure
VARIABLES stores, checkpoint, last

Scopes == {"project", "tenant"}
Handles == {"first", "second"}
Empty == 0
Tombstone == 1
Expected(h) == IF h = "first" THEN 2 ELSE 3
Charge(value) == CASE value = Empty -> 0 [] value = Tombstone -> 1 [] OTHER -> value
Bytes(rows) == Charge(rows["first"]) + Charge(rows["second"])
Budget == 5
Initial == [rows |-> [h \in Handles |-> Empty], charge |-> 0, user |-> "active", cut |-> 1]
Idle == [kind |-> "none", scope |-> "project", handle |-> "first", value |-> Empty]

Init ==
  /\ stores = [scope \in Scopes |-> Initial]
  /\ checkpoint = [valid |-> FALSE, scope |-> "project", state |-> Initial]
  /\ last = Idle

Issue(s, h, success) ==
  /\ stores[s].user = "active"
  /\ stores[s].rows[h] = Empty
  /\ LET target == IF AliasSameSecond /\ h = "second" THEN "first" ELSE h
         result == [stores[s].rows EXCEPT ![target] = Expected(h)]
         ok == success /\ Bytes(result) <= Budget
     IN
       /\ stores' = IF ok THEN [stores EXCEPT ![s].rows = result, ![s].charge = Bytes(result)] ELSE stores
       /\ last' = IF ok \/ PublishOnFailure THEN [kind |-> "issued", scope |-> s, handle |-> h, value |-> Expected(h)] ELSE Idle
  /\ UNCHANGED checkpoint

Render(s, h, surface) ==
  /\ stores[s].user = "active"
  /\ stores[s].cut <= 1
  /\ stores[s].rows[h] > Tombstone
  /\ last' = [kind |-> surface, scope |-> s, handle |-> h, value |-> stores[s].rows[h]]
  /\ UNCHANGED <<stores, checkpoint>>

Account(s, status) ==
  /\ IF status = "active" THEN stores[s].user # "active" ELSE stores[s].user = "active"
  /\ LET result == [h \in Handles |-> IF status = "deleted" /\ stores[s].rows[h] # Empty THEN Tombstone ELSE stores[s].rows[h]]
     IN stores' = [stores EXCEPT ![s].user = status, ![s].rows = result, ![s].charge = Bytes(result)]
  /\ last' = Idle
  /\ UNCHANGED checkpoint

Cutoff(s, sec) ==
  /\ stores[s].user # "deleted"
  /\ stores' = [stores EXCEPT ![s].cut = sec]
  /\ last' = Idle
  /\ UNCHANGED checkpoint

Capture(s) ==
  /\ checkpoint' = [valid |-> TRUE, scope |-> s, state |-> stores[s]]
  /\ last' = Idle
  /\ UNCHANGED stores

Restore(s) ==
  /\ checkpoint.valid /\ checkpoint.scope = s
  /\ stores' = [stores EXCEPT ![s] = checkpoint.state]
  /\ last' = Idle
  /\ UNCHANGED checkpoint

Reset(s) ==
  /\ stores' = [stores EXCEPT ![s] = Initial]
  /\ last' = Idle
  /\ UNCHANGED checkpoint

Next ==
  \/ \E s \in Scopes:
       \/ \E h \in Handles:
            \/ \E success \in BOOLEAN: Issue(s, h, success)
            \/ \E surface \in {"refresh", "cookie"}: Render(s, h, surface)
       \/ \E status \in {"active", "disabled", "deleted"}: Account(s, status)
       \/ \E sec \in 1..2: Cutoff(s, sec)
       \/ Capture(s) \/ Restore(s) \/ Reset(s)
  \/ UNCHANGED <<stores, checkpoint, last>>

ExactHandleAttributes ==
  \A s \in Scopes, h \in Handles: stores[s].rows[h] \in {Empty, Tombstone, Expected(h)}

NoPartialPublication ==
  last.kind = "issued" => stores[last.scope].rows[last.handle] = last.value

RenderOwnLiveRow ==
  last.kind \in {"refresh", "cookie"} =>
    /\ stores[last.scope].rows[last.handle] = last.value
    /\ last.value = Expected(last.handle)
    /\ stores[last.scope].user = "active"
    /\ stores[last.scope].cut <= 1

BudgetConsistent ==
  \A s \in Scopes: stores[s].charge = Bytes(stores[s].rows) /\ stores[s].charge <= Budget

=============================================================================
