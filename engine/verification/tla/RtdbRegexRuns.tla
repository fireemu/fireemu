------------------------------ MODULE RtdbRegexRuns ------------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES direct, packed, jump

States == 0..4
Blocks == {0..2, 3..3, 4..4}
Labels == {"advance", "jump", "loop", "restart"}

\* Canonical closed intervals represent maximal consecutive parts of a subset.
Pack(S) ==
  {p \in States \X States :
      /\ p[1] <= p[2]
      /\ (p[1]..p[2]) \subseteq S
      /\ (p[1] = 0 \/ p[1] - 1 \notin S)
      /\ p[2] + 1 \notin S}
Expand(R) == UNION {p[1]..p[2] : p \in R}

Direct(q, hit) ==
  (IF q < 3 /\ "advance" \in hit THEN {q + 1} ELSE {}) \cup
  (IF q < 3 /\ "jump" \in hit THEN {jump} ELSE {}) \cup
  (IF q = 3 /\ "loop" \in hit THEN {3} ELSE {}) \cup
  (IF q = 4 /\ "restart" \in hit THEN {0} ELSE {})

\* The row run containing 0 through 2 may have both a fixed edge and a next-state edge for the same input unit.
Advance(p) ==
  IF Fault = "fixedTarget" THEN {p[1] + 1}
  ELSE IF Fault = "missingEnd" THEN (p[1] + 1)..p[2]
  ELSE (p[1] + 1)..(p[2] + 1)
Project(p, hit) ==
  (IF p[1] < 3 /\ "advance" \in hit THEN Advance(p) ELSE {}) \cup
  (IF p[1] < 3 /\ "jump" \in hit THEN {jump} ELSE {}) \cup
  (IF p[1] = 3 /\ "loop" \in hit THEN {3} ELSE {}) \cup
  (IF p[1] = 4 /\ "restart" \in hit THEN {0} ELSE {})

Init ==
  /\ direct \in SUBSET States
  /\ packed = Pack(direct)
  /\ jump \in States

Next ==
  LET parts == UNION {Pack(Expand(packed) \cap b) : b \in Blocks}
  IN \E hit \in SUBSET Labels :
    /\ direct' = UNION {Direct(q, hit) : q \in direct}
    /\ packed' = Pack(UNION {Project(p, hit) : p \in parts})
    /\ UNCHANGED jump

SameSubset == direct = Expand(packed) /\ packed = Pack(direct)
================================================================================
