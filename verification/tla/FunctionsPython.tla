---- MODULE FunctionsPython ----
EXTENDS Naturals
VARIABLES checked, live, candidate, lastGood, phase, busy, snapshots
vars == <<checked, live, candidate, lastGood, phase, busy, snapshots>>
Init == /\ checked = FALSE /\ live = 0 /\ candidate = 0 /\ lastGood = 0
        /\ phase = 0 /\ busy = {} /\ snapshots = {}
Probe == /\ ~checked /\ checked' \in BOOLEAN
         /\ UNCHANGED <<live, candidate, lastGood, phase, busy, snapshots>>
Capture == /\ checked /\ candidate = 0
           /\ candidate' \in {1,2,3} \ snapshots
           /\ snapshots' = snapshots \cup {candidate'}
           /\ UNCHANGED <<checked, live, lastGood, phase, busy>>
Reject == /\ candidate # 0 /\ candidate' = 0 /\ phase' = 0
          /\ snapshots' = snapshots \ {candidate}
          /\ UNCHANGED <<checked, live, lastGood, busy>>
Validate == /\ candidate # 0 /\ phase = 0 /\ phase' = 1
            /\ UNCHANGED <<checked, live, lastGood, busy, snapshots, candidate>>
Accept == /\ phase = 1 /\ phase' = 2
          /\ UNCHANGED <<checked, live, lastGood, busy, snapshots, candidate>>
\* Reject remains enabled while waiting for the supervisor's activation response.
Activate == /\ phase = 2 /\ live' = candidate /\ lastGood' = candidate
          /\ candidate' = 0 /\ phase' = 0
          /\ snapshots' = busy \cup {candidate}
          /\ UNCHANGED <<checked, busy>>
Invoke == /\ live # 0 /\ busy' = busy \cup {live}
          /\ UNCHANGED <<checked, live, candidate, lastGood, phase, snapshots>>
Drain == \E g \in busy:
          /\ busy' = busy \ {g}
          /\ snapshots' = IF g = live THEN snapshots ELSE snapshots \ {g}
          /\ UNCHANGED <<checked, live, candidate, lastGood, phase>>
Next == Probe \/ Capture \/ Reject \/ Validate \/ Accept \/ Activate \/ Invoke \/ Drain
Safety == /\ live = lastGood /\ busy \subseteq snapshots
          /\ live # 0 => live \in snapshots
          /\ ~checked => (candidate = 0 /\ live = 0)
          /\ candidate # 0 => (candidate # live /\ candidate \notin busy)
          /\ phase # 0 => candidate # 0
====
