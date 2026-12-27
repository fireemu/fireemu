-------------------------- MODULE WorldKeyPool --------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Capacity, Worlds, Reuse
VARIABLES live, issued, pool, nextKey, pending, phase
vars == <<live, issued, pool, nextKey, pending, phase>>

\* issued is a monotonic issuance log kept even after teardown (0 = unassigned). The generator always yields a fresh key.
Init == /\ live = {} /\ issued = [w \in Worlds |-> 0]
        /\ pool = {} /\ nextKey = 1 /\ pending = 0 /\ phase = "idle"

Acquire(w) ==
  /\ phase \in {"idle", "running"} /\ issued[w] = 0
  /\ live' = live \cup {w}
  /\ phase' = IF Cardinality(live') >= 2 THEN "running" ELSE phase
  /\ UNCHANGED pending
  /\ IF pool = {}
        THEN /\ issued' = [issued EXCEPT ![w] = nextKey]
             /\ nextKey' = nextKey + 1 /\ UNCHANGED pool
        ELSE \E k \in pool :
             /\ issued' = [issued EXCEPT ![w] = k]
             /\ pool' = IF Reuse THEN pool ELSE pool \ {k}
             /\ UNCHANGED nextKey

BeginFill ==
  /\ phase = "running" /\ pending = 0 /\ Cardinality(pool) < Capacity
  /\ pending' = nextKey /\ nextKey' = nextKey + 1
  /\ UNCHANGED <<live, issued, pool, phase>>

FinishFill ==
  /\ phase = "running" /\ pending # 0
  /\ pool' = pool \cup {pending} /\ pending' = 0
  /\ UNCHANGED <<live, issued, nextKey, phase>>

Release(w) ==
  /\ w \in live /\ live' = live \ {w}
  /\ phase' = IF live' = {} THEN "stopping" ELSE phase
  /\ UNCHANGED <<issued, pool, nextKey, pending>>

\* While holding lifecycle, stop refilling and wipe remaining keys after joining.
Join ==
  /\ phase = "stopping" /\ phase' = "joined" /\ pending' = 0
  /\ UNCHANGED <<live, issued, pool, nextKey>>
Wipe ==
  /\ phase = "joined" /\ pool' = {} /\ phase' = "idle"
  /\ UNCHANGED <<live, issued, nextKey, pending>>
Done == /\ phase = "idle" /\ live = {} /\ \A w \in Worlds : issued[w] # 0
        /\ UNCHANGED vars
Next == (\E w \in Worlds : Acquire(w) \/ Release(w)) \/ BeginFill \/ FinishFill \/ Join \/ Wipe \/ Done

KeyUsedOnce == \A a,b \in Worlds : (issued[a] # 0 /\ issued[a] = issued[b]) => a = b
PoolBounded == Cardinality(pool) + (IF pending = 0 THEN 0 ELSE 1) <= Capacity
CleanShutdown ==
  /\ phase \in {"stopping", "joined"} => live = {}
  /\ phase = "joined" => pending = 0
  /\ phase = "idle" => (pool = {} /\ pending = 0)
  /\ live = {} => phase # "running"
=============================================================================
