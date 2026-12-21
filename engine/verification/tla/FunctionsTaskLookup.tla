---- MODULE FunctionsTaskLookup ----
EXTENDS Naturals

CONSTANTS Alias, StripPrefix
VARIABLES phase, keys, wrongSelection
vars == <<phase, keys, wrongSelection>>

\* Two aliases and a canonical task share a leaf. The fourth task has the first name in a different queue.
Tasks == 1..4
Queue(t) == IF t = 4 THEN "peer" ELSE "work"
Name(t) == CASE t = 2 -> "b/id" [] t = 3 -> "canonical/id" [] OTHER -> "a/id"
Key(t) == <<Queue(t), IF Alias THEN "id" ELSE Name(t)>>
Pending == {t \in Tasks : phase[t] = "pending"}
Init == /\ phase = [t \in Tasks |-> "free"]
        /\ keys = {}
        /\ wrongSelection = FALSE

Create(t) ==
    /\ Key(t) \notin keys
    /\ phase' = [phase EXCEPT ![t] = "pending"]
    /\ keys' = keys \cup {Key(t)}
    /\ UNCHANGED wrongSelection

\* The expected selector sets are independent of the runtime's equality and suffix comparisons.
Targets(q, s) ==
    IF q = "peer" THEN IF s \in {"id", "a/id"} THEN {4} ELSE {}
    ELSE CASE s = "id" -> {1, 2, 3}
           [] s = "a/id" -> {1}
           [] s = "b/id" -> {2}
           [] s = "canonical/id" -> {3}
           [] OTHER -> {}

Run(q, s) ==
    LET wanted == IF StripPrefix /\ s = "canonical/id" THEN "id" ELSE s
        selected == {t \in Pending : Queue(t) = q /\ wanted \in {"id", Name(t)}}
    IN /\ phase' = [t \in Tasks |-> IF t \in selected THEN "released" ELSE phase[t]]
       /\ wrongSelection' = (selected # (Pending \cap Targets(q, s)))
       /\ UNCHANGED keys

\* A DELETE can only address the canonical resource. Completion and deletion both retain ownership.
Retire(t) ==
    /\ phase[t] = "released" \/ (phase[t] = "pending" /\ t = 3)
    /\ phase' = [phase EXCEPT ![t] = "retained"]
    /\ UNCHANGED <<keys, wrongSelection>>

Expire(t) ==
    /\ phase[t] = "retained"
    /\ phase' = [phase EXCEPT ![t] = "free"]
    /\ keys' = keys \ {Key(t)}
    /\ UNCHANGED wrongSelection

Next == \/ \E t \in Tasks : Create(t) \/ Retire(t) \/ Expire(t)
        \/ \E q \in {"work", "peer"}, s \in {"id", "a/id", "b/id", "canonical/id", "unknown"} : Run(q, s)
Spec == Init /\ [][Next]_vars
NameOwnership == \A t \in Tasks : (Key(t) \in keys) <=> (phase[t] # "free")
Selection == ~wrongSelection
====
