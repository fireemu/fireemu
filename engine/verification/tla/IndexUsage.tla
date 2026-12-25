----------------------------- MODULE IndexUsage -----------------------------
EXTENDS Integers, Sequences
CONSTANTS Cap, Budget, MaxEntries
VARIABLES entries, total, largest, verdict, charged, history, stored
vars == <<entries, total, largest, verdict, charged, history, stored>>
Sat(n) == IF n > Cap THEN Cap ELSE n
Init == /\ entries = 0 /\ total = 0 /\ largest = 0 /\ verdict = "ok"
        /\ charged = 0 /\ history = <<>> /\ stored = -1
Add(b, n) ==
    /\ stored = -1 /\ verdict = "ok" /\ Len(history) < 2
    /\ entries' = Sat(entries + n)
    /\ total' = Sat(total + Sat(b * n))
    /\ largest' = IF b > largest THEN b ELSE largest
    /\ verdict' = IF entries' > MaxEntries THEN "count" ELSE IF b > Budget THEN "size" ELSE "ok"
    /\ history' = Append(history, <<b,n>>)
    /\ UNCHANGED <<charged, stored>>
Finish(s) ==
    /\ stored = -1 /\ verdict = "ok"
    /\ stored' = s /\ charged' = Sat(total + s)
    /\ verdict' = IF charged' > Budget THEN "budget" ELSE "ok"
    /\ UNCHANGED <<entries, total, largest, history>>
Next == (\E b \in 0..Cap, n \in 0..2 : Add(b,n))
        \/ (\E s \in 0..Cap : Finish(s))
        \/ ((stored /= -1 \/ verdict /= "ok") /\ UNCHANGED vars)
Item(i) == IF i <= Len(history) THEN history[i] ELSE <<0,0>>
Count == Item(1)[2] + Item(2)[2]
Sum == Item(1)[1] * Item(1)[2] + Item(2)[1] * Item(2)[2]
Accounting ==
    /\ entries = Sat(Count) /\ total = Sat(Sum)
    /\ largest = IF Item(1)[1] >= Item(2)[1] THEN Item(1)[1] ELSE Item(2)[1]
    /\ charged = IF stored = -1 THEN 0 ELSE Sat(Sum + stored)
    /\ verdict = CASE Count > MaxEntries -> "count"
                   [] Count <= MaxEntries /\ largest > Budget -> "size"
                   [] stored >= 0 /\ Sum + stored > Budget -> "budget"
                   [] OTHER -> "ok"
=============================================================================
