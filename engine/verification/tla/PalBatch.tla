------------------------------- MODULE PalBatch -------------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Deps, Modules, Nil
VARIABLES phase, valid, separate, fault, silent, done, queued
vars == <<phase, valid, separate, fault, silent, done, queued>>
Init ==
    /\ phase = "deps"
    /\ valid \in BOOLEAN
    /\ separate \in SUBSET Modules
    /\ fault \in Deps \cup Modules \cup {Nil}
    /\ silent \in Modules \cup {Nil}
    /\ done = {}
    /\ queued = {}
VerifyOne(m) ==
    /\ done' = IF m = fault THEN done ELSE done \cup {m}
    /\ phase' = IF m = fault THEN "failed" ELSE phase
    /\ UNCHANGED queued
Dependencies ==
    /\ phase = "deps"
    /\ IF Deps \subseteq done
       THEN /\ phase' = "collect"
            /\ UNCHANGED <<done, queued>>
       ELSE \E m \in Deps \ done : VerifyOne(m)
Collect ==
    /\ phase = "collect"
    /\ IF Modules \subseteq done \cup queued
       THEN /\ phase' = IF valid THEN "verify" ELSE "failed"
            /\ UNCHANGED <<done, queued>>
       ELSE \E m \in Modules \ (done \cup queued) :
                IF m \in separate
                THEN VerifyOne(m)
                ELSE /\ queued' = queued \cup {m}
                     /\ UNCHANGED <<done, phase>>
Verify ==
    /\ phase = "verify"
    /\ LET ok == fault \notin queued /\ (Cardinality(queued) <= 1 \/ silent \notin queued)
       IN /\ phase' = IF ok THEN "passed" ELSE "failed"
          /\ done' = IF ok THEN done \cup queued ELSE done
    /\ UNCHANGED queued
Done == phase \in {"passed", "failed"} /\ UNCHANGED <<phase, done, queued>>
Next == (Dependencies \/ Collect \/ Verify \/ Done) /\ UNCHANGED <<valid, separate, fault, silent>>
Sound == phase = "passed" => (valid /\ fault = Nil /\ done = Deps \cup Modules)
NoSilentBatch == phase = "passed" /\ Cardinality(queued) > 1 => silent \notin queued
Complete == phase = "failed" => (~valid \/ fault # Nil \/ silent \in queued)
DependencyOrder == queued # {} => Deps \subseteq done
NoExposure == queued \cap separate = {}
=============================================================================
