---- MODULE RtdbRulesReferenceCache ----
EXTENDS Naturals

CONSTANT Fault
Writers == {1, 2}
Keys == {1, 2}
Empty == 0
Broken == 3
Transient == 4
Stages == {"idle", "writing", "ready", "transient"}

VARIABLES files, stage, job, checked, answer, fromCache
vars == <<files, stage, job, checked, answer, fromCache>>

Init ==
    /\ files = [k \in Keys |-> Empty]
    /\ stage = [w \in Writers |-> "idle"]
    /\ job = [w \in Writers |-> 1]
    /\ checked = 1
    /\ answer = Empty
    /\ fromCache = FALSE

Begin(w, k) ==
    /\ stage[w] = "idle"
    /\ stage' = [stage EXCEPT ![w] = "writing"]
    /\ job' = [job EXCEPT ![w] = k]
    /\ UNCHANGED <<files, checked, answer, fromCache>>

Finish(w, reusable) ==
    /\ stage[w] = "writing"
    /\ stage' = [stage EXCEPT ![w] = IF reusable THEN "ready" ELSE "transient"]
    /\ UNCHANGED <<files, job, checked, answer, fromCache>>

Publish(w) ==
    /\ (stage[w] = "ready" \/ (Fault = "persist_transient" /\ stage[w] = "transient"))
    /\ files' = [files EXCEPT ![job[w]] = IF stage[w] = "ready" THEN job[w] ELSE Transient]
    /\ stage' = [stage EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<job, checked, answer, fromCache>>

FailSave(w) ==
    /\ stage[w] # "idle"
    /\ stage' = [stage EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<files, job, checked, answer, fromCache>>

Damage(k, value) ==
    /\ files' = [files EXCEPT ![k] = value]
    /\ UNCHANGED <<stage, job, checked, answer, fromCache>>

Compare(k, cacheEnabled, readable) ==
    LET useCache == cacheEnabled /\ readable /\
                    IF Fault = "ignore_checksum" THEN files[k] # Empty ELSE files[k] = k
    IN /\ checked' = k
       /\ fromCache' = useCache
       /\ answer' = IF useCache THEN files[k] ELSE k
       /\ UNCHANGED <<files, stage, job>>

Next ==
    \/ \E w \in Writers, k \in Keys : Begin(w, k)
    \/ \E w \in Writers : (\E reusable \in BOOLEAN : Finish(w, reusable)) \/ Publish(w) \/ FailSave(w)
    \/ \E k \in Keys, value \in Keys \cup {Broken} : Damage(k, value)
    \/ \E k \in Keys, enabled \in BOOLEAN, readable \in BOOLEAN : Compare(k, enabled, readable)

TypeOK ==
    /\ files \in [Keys -> Keys \cup {Empty, Broken, Transient}]
    /\ stage \in [Writers -> Stages]
    /\ job \in [Writers -> Keys]
    /\ checked \in Keys
    /\ answer \in Keys \cup {Empty, Broken, Transient}
    /\ fromCache \in BOOLEAN

CorrectReference == answer = Empty \/ answer = checked
NoTransientPersistent == \A k \in Keys : files[k] # Transient

====
