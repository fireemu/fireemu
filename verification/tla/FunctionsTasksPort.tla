------------------------ MODULE FunctionsTasksPort --------------------------
EXTENDS Naturals, Sequences

CONSTANTS Jobs, Capacity, Bypass
VARIABLES queue, accepted, delivered, refused
vars == <<queue, accepted, delivered, refused>>

Init ==
  /\ queue = <<>>
  /\ accepted = {}
  /\ delivered = {}
  /\ refused = {}

Admit(j) ==
  /\ j \notin accepted
  /\ Len(queue) < Capacity
  /\ queue' = Append(queue, j)
  /\ accepted' = accepted \cup {j}
  /\ UNCHANGED <<delivered, refused>>

Deliver ==
  /\ Len(queue) > 0
  /\ delivered' = delivered \cup {Head(queue)}
  /\ queue' = Tail(queue)
  /\ UNCHANGED <<accepted, refused>>

Direct(j) ==
  /\ j \notin refused
  /\ refused' = refused \cup {j}
  /\ delivered' = IF Bypass THEN delivered \cup {j} ELSE delivered
  /\ UNCHANGED <<accepted, queue>>

Idle == UNCHANGED vars

Spec == Init /\ [][(\E j \in Jobs : Admit(j) \/ Direct(j)) \/ Deliver \/ Idle]_vars
Pending == {queue[i] : i \in 1..Len(queue)}
AuthorizedDelivery == delivered \subseteq accepted
AdmissionAccounting == /\ Pending \cup delivered = accepted
                       /\ Pending \cap delivered = {}
                       /\ Len(queue) <= Capacity
=============================================================================
