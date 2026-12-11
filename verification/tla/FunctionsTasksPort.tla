------------------------ MODULE FunctionsTasksPort --------------------------
EXTENDS Naturals, Sequences

CONSTANTS Jobs, Capacity, Bypass, Future, Early
VARIABLES queue, accepted, delivered, refused, advanced
vars == <<queue, accepted, delivered, refused, advanced>>

Init ==
  /\ queue = <<>>
  /\ accepted = {}
  /\ delivered = {}
  /\ refused = {}
  /\ advanced = FALSE

Admit(j) ==
  /\ j \notin accepted
  /\ Len(queue) < Capacity
  /\ queue' = Append(queue, j)
  /\ accepted' = accepted \cup {j}
  /\ UNCHANGED <<delivered, refused, advanced>>

Eligible == {i \in 1..Len(queue) : Early \/ advanced \/ queue[i] \notin Future}

Deliver ==
  \E i \in Eligible :
    /\ \A prior \in Eligible : i <= prior
    /\ delivered' = delivered \cup {queue[i]}
    /\ queue' = SubSeq(queue, 1, i - 1) \o SubSeq(queue, i + 1, Len(queue))
    /\ UNCHANGED <<accepted, refused, advanced>>

Direct(j) ==
  /\ j \notin refused
  /\ refused' = refused \cup {j}
  /\ delivered' = IF Bypass THEN delivered \cup {j} ELSE delivered
  /\ UNCHANGED <<accepted, queue, advanced>>

Advance == /\ advanced' = TRUE /\ UNCHANGED <<queue, accepted, delivered, refused>>

Idle == UNCHANGED vars

Spec == Init /\ [][(\E j \in Jobs : Admit(j) \/ Direct(j)) \/ Deliver \/ Advance \/ Idle]_vars
Pending == {queue[i] : i \in 1..Len(queue)}
AuthorizedDelivery == delivered \subseteq accepted
NotEarly == advanced \/ delivered \cap Future = {}
AdmissionAccounting == /\ Pending \cup delivered = accepted
                       /\ Pending \cap delivered = {}
                       /\ Len(queue) <= Capacity
=============================================================================
