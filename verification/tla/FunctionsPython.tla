---- MODULE FunctionsPython ----
EXTENDS Naturals
VARIABLES checked, live, candidate, lastGood
vars == <<checked, live, candidate, lastGood>>
Init == /\ checked = FALSE /\ live = 0 /\ candidate = 0 /\ lastGood = 0
Probe == /\ ~checked /\ checked' \in BOOLEAN
         /\ UNCHANGED <<live, candidate, lastGood>>
Capture == /\ checked /\ candidate = 0
           /\ candidate' \in {1,2} \ {live}
           /\ UNCHANGED <<checked, live, lastGood>>
Reject == /\ candidate # 0 /\ candidate' = 0
          /\ UNCHANGED <<checked, live, lastGood>>
Ready == /\ candidate # 0 /\ live' = candidate /\ lastGood' = candidate
         /\ candidate' = 0 /\ UNCHANGED checked
Next == Probe \/ Capture \/ Reject \/ Ready
Safety == /\ live = lastGood
          /\ ~checked => (candidate = 0 /\ live = 0)
          /\ candidate # 0 => candidate # live
====
