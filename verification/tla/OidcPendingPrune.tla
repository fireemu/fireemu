----------------------------- MODULE OidcPendingPrune -----------------------------
EXTENDS Naturals, FiniteSets

CONSTANT KeepRetired
VARIABLES generation, pending, last

Projects == {"daemon", "affected", "other"}
Slots == 1..2
Capacity == 3
Init ==
  /\ generation = [p \in Projects |-> 1]
  /\ pending = {}
  /\ last = [issued |-> FALSE, room |-> FALSE, admitted |-> FALSE, live |-> {}]

Advance(p) ==
  /\ p # "daemon"
  /\ generation[p] < 3
  /\ generation' = [generation EXCEPT ![p] = @ + 1]
  /\ last' = [last EXCEPT !.issued = FALSE]
  /\ UNCHANGED pending

Issue(p, slot) ==
  /\ LET entry == [project |-> p, serial |-> generation[p], slot |-> slot]
         live == {e \in pending : e.serial = generation[e.project]}
         kept == IF KeepRetired THEN pending ELSE live
         room == Cardinality(live) < Capacity
         admitted == Cardinality(kept) < Capacity
     IN
       /\ entry \notin pending
       /\ pending' = IF admitted THEN kept \cup {entry} ELSE kept
       /\ last' = [issued |-> TRUE, room |-> room, admitted |-> admitted, live |-> live]
  /\ UNCHANGED generation

Next ==
  \/ \E p \in Projects: Advance(p) \/ (\E slot \in Slots : Issue(p, slot))
  \/ UNCHANGED <<generation, pending, last>>

NoRetiredOnIssuance ==
  last.issued => \A e \in pending: e.serial = generation[e.project]

PreserveLive ==
  last.issued => last.live \subseteq pending

AdmitWithRoom ==
  last.issued => last.room = last.admitted

=============================================================================
