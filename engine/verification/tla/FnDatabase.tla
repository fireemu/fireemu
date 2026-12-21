---- MODULE FnDatabase ----
EXTENDS Naturals, FiniteSets
VARIABLES phase, queued, running, done
Refs == {"a", "b"}
Init == /\ phase = "capture" /\ queued = {} /\ running = {} /\ done = {}
Next == \/ /\ phase = "capture" /\ phase' = "published"
           /\ queued' = Refs /\ UNCHANGED <<running, done>>
        \/ \E r \in queued :
            /\ queued' = queued \ {r} /\ running' = running \cup {r}
            /\ UNCHANGED <<phase, done>>
        \/ \E r \in running :
            /\ running' = running \ {r} /\ done' = done \cup {r}
            /\ UNCHANGED <<phase, queued>>
        \/ /\ done = Refs /\ UNCHANGED <<phase, queued, running, done>>
Safety == phase = "published" =>
          /\ queued \cup running \cup done = Refs
          /\ Cardinality(queued) + Cardinality(running) + Cardinality(done) = Cardinality(Refs)
          /\ (queued = {} /\ running = {}) => done = Refs
====
