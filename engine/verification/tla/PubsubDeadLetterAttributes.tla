-------------------- MODULE PubsubDeadLetterAttributes --------------------
(* An ordered source has an exhausted head and one waiting successor. IAM
   grants and destination stay available. All other size checks pass.
   A failed transfer leaves the reservation intact for the next retry. *)
EXTENDS Naturals
CONSTANT ForwardLimit
VARIABLES attrs, head, failures, delivered
vars == <<attrs, head, failures, delivered>>

Init ==
  /\ attrs \in 96..100
  /\ head = "exhausted"
  /\ failures = 0
  /\ delivered = FALSE

Reserve ==
  /\ head = "exhausted"
  /\ head' = "ST_FORWARD_PENDING"
  /\ UNCHANGED <<attrs, failures, delivered>>

Forward ==
  /\ head = "ST_FORWARD_PENDING"
  /\ IF attrs + 4 <= ForwardLimit
     THEN /\ head' = "forwarded"
          /\ UNCHANGED failures
     ELSE /\ UNCHANGED head
          /\ failures' = IF failures < 2 THEN failures + 1 ELSE failures
  /\ UNCHANGED <<attrs, delivered>>

PullNext ==
  /\ head = "forwarded"
  /\ ~delivered
  /\ delivered' = TRUE
  /\ UNCHANGED <<attrs, head, failures>>

Next == Reserve \/ Forward \/ PullNext \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Reserve) /\ WF_vars(Forward) /\ WF_vars(PullNext)

Ordered == delivered => head = "forwarded"
(* Two identical refusals reach a fixed point: retries cannot change the count or cap. *)
NoRetryStall == ~(head = "ST_FORWARD_PENDING" /\ failures = 2)
ForwardProgress == <>(head = "forwarded")
OrderingKeyProgress == <>delivered
=============================================================================
