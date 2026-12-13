---- MODULE UiFunctionsConsole ----
EXTENDS Naturals
VARIABLES epoch, last, seenEpoch, seen, view
vars == <<epoch, last, seenEpoch, seen, view>>
Base(n) == IF n > 2 THEN n - 2 ELSE 0
Window(n) == (Base(n) + 1)..n
Init == epoch = 0 /\ last = 0 /\ seenEpoch = 0 /\ seen = 0 /\ view = {}
Append == last < 5 /\ last' = last + 1 /\ UNCHANGED <<epoch, seenEpoch, seen, view>>
Reset == epoch < 2 /\ epoch' = epoch + 1 /\ last' \in {0, last} /\ UNCHANGED <<seenEpoch, seen, view>>
Poll == /\ UNCHANGED <<epoch, last>>
        /\ seenEpoch' = epoch /\ seen' = last
        /\ view' = IF epoch # seenEpoch \/ seen < Base(last)
                   THEN Window(last)
                   ELSE (view \cup ((seen + 1)..last)) \cap Window(last)
Next == Append \/ Reset \/ Poll
Consistent == view = Window(seen) /\ (seenEpoch = epoch => seen <= last)
====
