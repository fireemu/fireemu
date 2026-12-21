---- MODULE RemoteConfig ----
EXTENDS Naturals, Sequences
VARIABLES head, history, events, lastSource, copied, saved

Wildcard == 7
Stale == 8

Live == <<head, history, events, lastSource, copied>>

Init == /\ saved = <<>>
        /\ head = 0 /\ history = <<>> /\ events = 0
        /\ lastSource = 0 /\ copied = 0

Commit(src) ==
  /\ head < 6
  /\ src \in 0..Len(history)
  /\ head' = head + 1
  /\ events' = events + 1
  /\ lastSource' = IF src = 0 THEN 0 ELSE history[src].number
  /\ copied' = IF src = 0 THEN head' ELSE history[src].payload
  /\ history' = Append(IF Len(history) = 3 THEN Tail(history) ELSE history,
                       [number |-> head', payload |-> copied'])

Request(tag, validate, src) ==
  IF tag \in {head, Wildcard} /\ ~validate /\ src <= Len(history)
  THEN Commit(src)
  ELSE UNCHANGED <<head, history, events, lastSource, copied>>

Next == \/ /\ head <= 2 /\ saved' = Live /\ UNCHANGED Live
        \/ /\ saved # <<>> /\ head' = saved[1] /\ history' = saved[2]
           /\ events' = saved[3] /\ lastSource' = saved[4] /\ copied' = saved[5]
           /\ UNCHANGED saved
        \/ /\ UNCHANGED saved
           /\ \E tag \in {head, Wildcard, Stale}, validate \in BOOLEAN, src \in 0..4 :
                 Request(tag, validate, src)

Safe == /\ Len(history) = (IF head < 3 THEN head ELSE 3)
        /\ events = head
        /\ \A i \in DOMAIN history : history[i].number = head - Len(history) + i
        /\ \A i \in DOMAIN history : history[i].payload \in 1..history[i].number
        /\ lastSource = 0 \/ (lastSource < head /\ head <= lastSource + 3)
        /\ head = 0 \/ history[Len(history)].payload = copied
====
