----------------------- MODULE AuthBatchSanityEmail -------------------------
EXTENDS Naturals
CONSTANTS ActiveOnly, KeepOld
VARIABLES created, active, recorded, clock

Ids == 1..3
Owners == {u \in Ids : created[u] > 0}
Init ==
  /\ created = [u \in Ids |-> 0]
  /\ active = 0
  /\ recorded = [u \in Ids |-> 0]
  /\ clock = 1

(* Replacement first deletes the previous row. The new account receives a new creation sequence. *)
Import(u) ==
  /\ clock <= 5
  /\ created' = [created EXCEPT ![u] = clock]
  /\ active' = u
  /\ clock' = clock + 1
  /\ recorded' =
       IF Owners \ {u} = {} THEN recorded
       ELSE [x \in Ids |->
               IF x = u /\ (~KeepOld \/ recorded[x] = 0) THEN clock
               ELSE IF x = active /\ recorded[x] = 0 THEN created[x]
               ELSE recorded[x]]

Delete(u) ==
  /\ u \in Owners
  /\ created' = [created EXCEPT ![u] = 0]
  /\ active' = 0
  /\ UNCHANGED <<recorded, clock>>

Next ==
  \/ \E u \in Ids : Import(u) \/ Delete(u)
  \/ UNCHANGED <<created, active, recorded, clock>>

Lookup == {u \in Owners : u = active \/ (~ActiveOnly /\ recorded[u] > 0)}
Visible == Lookup = Owners
Ordered == \A u, v \in Lookup : (created[u] < created[v]) = (recorded[u] < recorded[v])
=============================================================================
