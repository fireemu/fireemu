------------------------- MODULE SuiteProcessPool -------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Groups, Width
VARIABLES pending, active, done, interrupted, stopped
vars == <<pending, active, done, interrupted, stopped>>

Init ==
  /\ pending = Groups
  /\ active = {}
  /\ done = {}
  /\ interrupted = FALSE
  /\ stopped = {}

Start(g) ==
  /\ ~interrupted
  /\ g \in pending
  /\ Cardinality(active) < Width
  /\ pending' = pending \ {g}
  /\ active' = active \cup {g}
  /\ UNCHANGED <<done, stopped, interrupted>>

Finish(g) ==
  /\ ~interrupted
  /\ g \in active
  /\ active' = active \ {g}
  /\ done' = done \cup {g}
  /\ UNCHANGED <<pending, stopped, interrupted>>

Interrupt ==
  /\ ~interrupted
  /\ interrupted' = TRUE
  /\ UNCHANGED <<pending, active, done, stopped>>

Stop(g) ==
  /\ interrupted
  /\ g \in active
  /\ active' = active \ {g}
  /\ stopped' = stopped \cup {g}
  /\ UNCHANGED <<pending, done, interrupted>>

Terminal == active = {} /\ (interrupted \/ pending = {})
Work == \E g \in Groups : Start(g) \/ Finish(g) \/ Stop(g)
Next == Work \/ Interrupt \/ (Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)

Bound == Cardinality(active) <= Width
Partition ==
  /\ pending \cup active \cup done \cup stopped = Groups
  /\ Cardinality(pending) + Cardinality(active) + Cardinality(done) + Cardinality(stopped) = Cardinality(Groups)
  /\ interrupted \/ stopped = {}
Progress == <>Terminal
NoStartAfterInterrupt == [][interrupted => pending' = pending]_vars
=============================================================================
