---- MODULE FirestoreRequestClock ----
EXTENDS Naturals
CONSTANT ClearRewind
VARIABLES phase, wall, floor, commit, rewound, request
vars == <<phase, wall, floor, commit, rewound, request>>
Init == /\ phase = 0 /\ wall = 0 /\ floor = 2 /\ commit = 2
        /\ rewound = TRUE /\ request = 0
Resume == /\ phase = 0 /\ phase' = 1 /\ UNCHANGED <<commit, request>>
          /\ \/ /\ floor' = commit + 1 /\ wall' = wall /\ rewound' = ~ClearRewind
             \/ /\ wall' = floor /\ UNCHANGED <<floor, rewound>>
Write == /\ phase < 3 /\ phase' = phase + 1
         /\ UNCHANGED <<wall, floor>>
         /\ commit' = commit + 1
         /\ rewound' = (rewound /\ (~ClearRewind \/ wall < floor))
         /\ request' = IF rewound' THEN wall ELSE commit'
Next == Resume \/ (phase > 0 /\ Write) \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
UsesCommit == phase >= 2 => request = commit
====
