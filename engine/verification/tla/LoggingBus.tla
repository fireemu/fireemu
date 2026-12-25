---- MODULE LoggingBus ----
EXTENDS Naturals, Sequences
VARIABLES seq, history, replay, cursor, seen, phase
vars == <<seq, history, replay, cursor, seen, phase>>
Init == /\ seq = 0 /\ history = <<>> /\ replay = <<>>
        /\ cursor = 0 /\ seen = <<>> /\ phase = "waiting"
Publish == /\ phase # "closed" /\ seq < 7
           /\ seq' = seq + 1
           /\ history' = Append(IF Len(history) = 2 THEN Tail(history) ELSE history, seq')
           /\ UNCHANGED <<replay, cursor, seen, phase>>
Subscribe == /\ phase = "waiting" /\ phase' = "open"
             /\ replay' = history /\ cursor' = seq
             /\ UNCHANGED <<history, seq, seen>>
Replay == /\ phase = "open" /\ replay # <<>>
          /\ seen' = Append(seen, Head(replay)) /\ replay' = Tail(replay)
          /\ UNCHANGED <<seq, history, cursor, phase>>
Live == /\ phase = "open" /\ replay = <<>> /\ cursor < seq
        /\ cursor' = IF seq > cursor + 3 THEN seq - 2 ELSE cursor + 1
        /\ seen' = Append(seen, cursor')
        /\ UNCHANGED <<seq, history, replay, phase>>
Close == /\ phase' = "closed" /\ UNCHANGED <<seq, history, replay, cursor, seen>>
Next == Publish \/ Subscribe \/ Replay \/ Live \/ Close
Safety == /\ Len(history) <= 2 /\ cursor <= seq
          /\ \A i \in 1..Len(history): history[i] = seq - Len(history) + i
          /\ \A i \in 1..Len(seen): seen[i] <= cursor
          /\ \A i \in 2..Len(seen): seen[i-1] < seen[i]
====
