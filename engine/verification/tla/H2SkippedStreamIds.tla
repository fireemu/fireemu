---- MODULE H2SkippedStreamIds ----
\* How the h2c server tells a late HEADERS on a stream id the client skipped (RFC 9113 5.1.1: a connection error)
\* from one on a stream that has closed (5.1: a reset of that stream is allowed). The server keeps the latest K
\* ranges of skipped ids in a ring (h2_note_skipped_sids / h2_sid_never_opened in native/io/femu_server.c).
\* `hist` is the ghost record of every skipped range, computed independently of the server's bookkeeping.
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS MaxSid, K, Fault   \* Fault: "none", "lo_last" (a range starts at the last opened id),
                             \* "drop_new" (a full ring keeps its old ranges and loses the new one)

VARIABLES last, opened, ring, hist, verdict, probe
vars == <<last, opened, ring, hist, verdict, probe>>

Odd(n) == n % 2 = 1
Ids == {n \in 1..MaxSid : Odd(n)}
Covered(rs) == UNION {{s \in Ids : rs[i].lo <= s /\ s <= rs[i].hi} : i \in 1..Len(rs)}
LastK(s) == IF Len(s) <= K THEN s ELSE SubSeq(s, Len(s) - K + 1, Len(s))
Push(rs, g) == IF Len(rs) < K THEN Append(rs, g) ELSE IF Fault = "drop_new" THEN rs ELSE Append(Tail(rs), g)

Init ==
  /\ last = 0
  /\ opened = {}
  /\ ring = <<>>
  /\ hist = <<>>
  /\ verdict = "none"
  /\ probe = 0

\* The client opens stream n, above every id it used before
Open(n) ==
  LET lo == IF last = 0 THEN 1 ELSE IF Fault = "lo_last" THEN last ELSE last + 2
      trueLo == IF last = 0 THEN 1 ELSE last + 2
  IN /\ n > last
     /\ ring' = IF n > lo THEN Push(ring, [lo |-> lo, hi |-> n - 2]) ELSE ring
     /\ hist' = IF n > trueLo THEN Append(hist, [lo |-> trueLo, hi |-> n - 2]) ELSE hist
     /\ opened' = opened \cup {n}
     /\ last' = n
     /\ UNCHANGED <<verdict, probe>>

\* A late HEADERS names stream s at or below the last opened id
Late(s) ==
  /\ s <= last
  /\ verdict' = IF s \in Covered(ring) THEN "conn" ELSE "stream"
  /\ probe' = s
  /\ UNCHANGED <<last, opened, ring, hist>>

Next == \E n \in Ids : Open(n) \/ Late(n)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ last \in 0..MaxSid
  /\ opened \subseteq Ids
  /\ Len(ring) <= K
  /\ verdict \in {"none", "conn", "stream"}

\* The connection is never ended for a stream the client really opened
NoFalseConnectionError == verdict = "conn" => probe \notin opened

\* The ring covers exactly the ids of the latest K skipped ranges
RingIsLatestGaps == Covered(ring) = Covered(LastK(hist))

\* A late HEADERS on an id of the latest K skipped ranges always ends the connection
RecentSkippedDetected == (verdict = "stream" /\ probe \notin opened) => probe \notin Covered(LastK(hist))
====
