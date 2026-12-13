---- MODULE FunctionsPython ----
EXTENDS Naturals
VARIABLES checked, live, candidate, lastGood, validated, busy, snapshots
vars == <<checked, live, candidate, lastGood, validated, busy, snapshots>>
Init == /\ checked = FALSE /\ live = 0 /\ candidate = 0 /\ lastGood = 0
        /\ validated = FALSE /\ busy = {} /\ snapshots = {}
Probe == /\ ~checked /\ checked' \in BOOLEAN
         /\ UNCHANGED <<live, candidate, lastGood, validated, busy, snapshots>>
Capture == /\ checked /\ candidate = 0
           /\ candidate' \in {1,2,3} \ snapshots
           /\ snapshots' = snapshots \cup {candidate'}
           /\ UNCHANGED <<checked, live, lastGood, validated, busy>>
Reject == /\ candidate # 0 /\ candidate' = 0 /\ validated' = FALSE
          /\ snapshots' = snapshots \ {candidate}
          /\ UNCHANGED <<checked, live, lastGood, busy>>
Validate == /\ candidate # 0 /\ validated' = TRUE
            /\ UNCHANGED <<checked, live, lastGood, busy, snapshots, candidate>>
Accept == /\ validated /\ live' = candidate /\ lastGood' = candidate
          /\ candidate' = 0 /\ validated' = FALSE
          /\ snapshots' = busy \cup {candidate}
          /\ UNCHANGED <<checked, busy>>
Invoke == /\ live # 0 /\ busy' = busy \cup {live}
          /\ UNCHANGED <<checked, live, candidate, lastGood, validated, snapshots>>
Drain == \E g \in busy:
          /\ busy' = busy \ {g}
          /\ snapshots' = IF g = live THEN snapshots ELSE snapshots \ {g}
          /\ UNCHANGED <<checked, live, candidate, lastGood, validated>>
Next == Probe \/ Capture \/ Reject \/ Validate \/ Accept \/ Invoke \/ Drain
Safety == /\ live = lastGood /\ busy \subseteq snapshots
          /\ live # 0 => live \in snapshots
          /\ ~checked => (candidate = 0 /\ live = 0)
          /\ candidate # 0 => (candidate # live /\ candidate \notin busy)
          /\ validated => candidate # 0
====
