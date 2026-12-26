-------------------------- MODULE PubsubPushAttempts --------------------------
EXTENDS Naturals
CONSTANTS MaxAttempts, NackRest, Renew
(* Independent keys on a stable subscription. The first endpoint response always fails,
   the second always succeeds. A fair worker retries after each finite backoff. *)
VARIABLES attempts, sent, batch, acked, dlq, expired
vars == <<attempts, sent, batch, acked, dlq, expired>>
Ids == 1..2
Init == /\ attempts = [i \in Ids |-> 0]
        /\ sent = attempts /\ batch = {} /\ acked = {} /\ dlq = {} /\ expired = {}
Pull ==
  /\ batch = {} /\ acked \cup dlq # Ids
  /\ LET ready == Ids \ (acked \cup dlq)
         exhausted == {i \in ready : attempts[i] = MaxAttempts}
     IN /\ dlq' = dlq \cup exhausted
        /\ expired' = {}
        /\ batch' = ready \ exhausted
        /\ attempts' = [i \in Ids |-> IF i \in batch' THEN attempts[i]+1 ELSE attempts[i]]
  /\ UNCHANGED <<sent, acked>>
(* The first request consumes its entire deadline. Without renewal the same
   sweep also expires the queued key, though its HTTP request can still succeed. *)
Lapse ==
  /\ 1 \in batch /\ expired = {}
  /\ expired' = IF Renew THEN {1} ELSE batch
  /\ UNCHANGED <<attempts, sent, batch, acked, dlq>>
Send ==
  /\ batch # {}
  /\ LET i == IF 1 \in batch THEN 1 ELSE 2
     IN /\ sent' = [sent EXCEPT ![i] = @ + 1]
        /\ acked' = IF i = 2 /\ i \notin expired THEN acked \cup {i} ELSE acked
        /\ batch' = IF i = 1 /\ NackRest THEN {} ELSE batch \ {i}
  /\ UNCHANGED <<attempts, dlq, expired>>
Next == Pull \/ Lapse \/ Send
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
SentBeforeDeadLetter == \A i \in dlq : sent[i] = MaxAttempts
SuccessNeverDeadLettered == sent[2] > 0 => 2 \notin dlq
Independent == <>(2 \in acked /\ sent[1] = 1)
=============================================================================
