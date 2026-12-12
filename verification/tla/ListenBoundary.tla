------------------------- MODULE ListenBoundary -------------------------
EXTENDS Naturals, Sequences

CONSTANTS EarlyAdd, LateClose
VARIABLES latest, queued, dirty, boundary, cutoff, sent
vars == <<latest, queued, dirty, boundary, cutoff, sent>>

\* One earlier snapshot is stalled when this history begins.
Init ==
  /\ latest = 1 /\ queued = <<1>> /\ dirty = FALSE
  /\ boundary = 0 /\ cutoff = 0 /\ sent = <<>>

Write ==
  /\ latest < 4 /\ latest' = latest + 1
  /\ queued' = IF cutoff = 0 /\ Len(queued) = 0 THEN <<latest'>> ELSE queued
  /\ dirty' = IF cutoff = 0 THEN Len(queued) > 0 ELSE dirty
  /\ UNCHANGED <<boundary, cutoff, sent>>

Settle == IF dirty THEN Append(queued, latest) ELSE queued
Add ==
  /\ cutoff = 0 /\ boundary = 0
  /\ boundary' = latest
  /\ queued' = IF EarlyAdd THEN queued ELSE Settle
  /\ dirty' = (EarlyAdd /\ dirty)
  /\ UNCHANGED <<latest, cutoff, sent>>

HalfClose ==
  /\ cutoff = 0 /\ cutoff' = latest
  /\ queued' = IF LateClose THEN queued ELSE Settle
  /\ dirty' = (LateClose /\ dirty)
  /\ UNCHANGED <<latest, boundary, sent>>

Drain ==
  /\ Len(queued) > 0
  /\ sent' = Append(sent, Head(queued))
  /\ queued' = IF Len(queued) = 1 THEN Tail(Settle) ELSE Tail(queued)
  /\ dirty' = (dirty /\ Len(queued) > 1)
  /\ UNCHANGED <<latest, boundary, cutoff>>

Finished == cutoff # 0 /\ Len(queued) = 0 /\ UNCHANGED vars
Next == Write \/ Add \/ HalfClose \/ Drain \/ Finished
History == sent \o queued
Consistent == boundary = 0 \/ \E i \in DOMAIN History : History[i] = boundary
LastVersion == cutoff # 0 /\ Len(queued) = 0 => sent[Len(sent)] = cutoff
Ordered == \A i, j \in DOMAIN History : i < j => History[i] < History[j]
=========================================================================
