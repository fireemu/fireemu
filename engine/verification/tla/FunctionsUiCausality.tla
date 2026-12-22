------------------------- MODULE FunctionsUiCausality -------------------------
EXTENDS Naturals, Sequences

CONSTANT PreserveStale
VARIABLES entries, epoch, next, evicted, gaps
vars == <<entries, epoch, next, evicted, gaps>>
Limit == 2
View == 1

Init == /\ entries = <<>>
        /\ epoch = 0
        /\ next = 1
        /\ evicted = 0
        /\ gaps = 0

Register ==
    /\ next <= 4
    /\ entries' = Append(IF Len(entries) = Limit THEN Tail(entries) ELSE entries,
                         [id |-> next, generation |-> epoch, phase |-> "registered"])
    /\ evicted' = evicted + (IF Len(entries) = Limit THEN 1 ELSE 0)
    /\ next' = next + 1
    /\ UNCHANGED <<epoch, gaps>>

Progress(i, phase) ==
    /\ i \in 1..Len(entries)
    /\ entries' = [entries EXCEPT ![i].phase = phase]
    /\ UNCHANGED <<epoch, next, evicted, gaps>>

Reset ==
    /\ epoch < 2
    /\ epoch' = epoch + 1
    /\ entries' = IF PreserveStale THEN entries ELSE <<>>
    /\ gaps' = gaps + 1
    /\ UNCHANGED <<next, evicted>>

Next ==
    Register \/ Reset \/
    \E i \in 1..Len(entries):
        \/ /\ entries[i].phase \in {"registered", "retry"}
           /\ Progress(i, "running")
        \/ /\ entries[i].phase = "running"
           /\ \E p \in {"retry", "completed", "failed"} : Progress(i, p)

Spec == Init /\ [][Next]_vars
Terminal(e) == e.phase \in {"completed", "failed"}
Live == SelectSeq(entries, LAMBDA e : ~Terminal(e))
Done == SelectSeq(entries, LAMBDA e : Terminal(e))
Ordered == Live \o Done
Published == SubSeq(Ordered, 1, IF Len(Ordered) > View THEN View ELSE Len(Ordered))

SameEpoch == \A i \in 1..Len(entries) : entries[i].generation = epoch
Bounds == Len(entries) <= Limit /\ Len(Published) <= View /\ gaps = epoch
OrderedIds == \A i,j \in 1..Len(entries) : i < j => entries[i].id < entries[j].id
LiveFirst == Len(Live) > 0 => ~Terminal(Published[1])
=============================================================================
