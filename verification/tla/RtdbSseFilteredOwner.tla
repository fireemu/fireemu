------------------------ MODULE RtdbSseFilteredOwner ------------------------
EXTENDS Integers

CONSTANT Fault
VARIABLES connection, owned, committed, sent, lastMethod

None == "none"
Idle == "idle"
Owner == "owner"
Public == "public"
Closed == "closed"

Init == /\ connection = Idle /\ owned = FALSE /\ committed = FALSE /\ sent = None /\ lastMethod = None

Open(mode) ==
  /\ connection \in {Idle, Closed}
  /\ connection' = mode
  /\ owned' = (mode = Owner)
  /\ committed' = FALSE /\ sent' = None /\ lastMethod' = None

Drop ==
  /\ connection \in {Owner, Public}
  /\ connection' = Closed
  /\ owned' = (Fault = "leak" /\ owned)
  /\ UNCHANGED <<committed, sent, lastMethod>>

Delivery(method, relative, shape, stays, different) ==
  IF ~different THEN None
  ELSE IF (method = "set" \/ Fault = "relativePatch") /\ relative
          /\ shape = "object" /\ stays THEN "relative"
  ELSE "whole"

Publish(method, relative, shape, stays, different, overlaps, success) ==
  LET event == Delivery(method, relative, shape, stays, different)
  IN /\ connection \in {Owner, Public}
     /\ committed' = success
     /\ lastMethod' = method
     /\ sent' = IF owned /\ overlaps /\ success THEN event ELSE None
     /\ UNCHANGED <<connection, owned>>

Next ==
  \/ \E mode \in {Owner, Public}: Open(mode)
  \/ Drop
  \/ \E method \in {"set", "patch"}, shape \in {"object", "other"},
        relative, stays, different, overlaps, success \in BOOLEAN:
        Publish(method, relative, shape, stays, different, overlaps, success)

ExactOwnership == owned = (connection = Owner)
OnlyCommitted == sent # None => committed
OwnerDelivery == sent # None => connection \in {Owner, Closed}
PatchWhole == lastMethod = "patch" => sent # "relative"
=============================================================================
