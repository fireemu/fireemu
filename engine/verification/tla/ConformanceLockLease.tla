-------------------------- MODULE ConformanceLockLease -------------------------
EXTENDS Naturals, FiniteSets

CONSTANT SkipLeaseDrain
Generations == {"first", "second"}
None == "none"
VARIABLES launcher, suite, generation, leases, used
vars == <<launcher, suite, generation, leases, used>>

Init ==
  /\ launcher = None
  /\ suite = None
  /\ generation = None
  /\ leases = {}
  /\ used = {}

Start(g) ==
  /\ launcher = None
  /\ suite = None
  /\ SkipLeaseDrain \/ leases = {}
  /\ g \notin used
  /\ launcher' = g
  /\ suite' = g
  /\ generation' = g
  /\ used' = used \cup {g}
  /\ UNCHANGED leases

LauncherExits ==
  /\ launcher # None
  /\ launcher' = None
  /\ UNCHANGED <<suite, generation, leases, used>>

SuiteExits ==
  /\ suite # None
  /\ suite' = None
  /\ UNCHANGED <<launcher, generation, leases, used>>

Attach(g) ==
  /\ g = generation
  /\ leases' = leases \cup {g}
  /\ UNCHANGED <<launcher, suite, generation, used>>

ResourceExits(g) ==
  /\ g \in leases
  /\ leases' = leases \ {g}
  /\ UNCHANGED <<launcher, suite, generation, used>>

Next ==
  \/ LauncherExits
  \/ SuiteExits
  \/ \E g \in Generations : Start(g) \/ Attach(g) \/ ResourceExits(g)

Spec == Init /\ [][Next]_vars

OneActiveGeneration ==
  Cardinality(({launcher, suite} \ {None}) \cup leases) <= 1

NoStaleAttach ==
  \A g \in Generations : g # generation => ~ENABLED Attach(g)
=============================================================================
