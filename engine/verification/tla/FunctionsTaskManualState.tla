---- MODULE FunctionsTaskManualState ----
EXTENDS FiniteSets, Naturals

CONSTANTS TaskFirst, IgnoreFuture
VARIABLES background, arrived, pending, released, slot, done, overtook
vars == <<background, arrived, pending, released, slot, done, overtook>>

Tasks == {"one", "peer"}
Work == Tasks \cup {"manual", "clock", "source"}
Accepted == IF background THEN arrived ELSE arrived \ {"source"}
Active == IF slot \in Work THEN {slot} ELSE {}
Ready == pending \ (Tasks \ released)

Init == /\ background \in BOOLEAN
        /\ arrived = {} /\ pending = {} /\ released = {}
        /\ slot = "http" /\ done = {} /\ overtook = FALSE

\* The switch applies only to data-change delivery. All arrivals happen behind the held HTTP worker.
Admit(w) == /\ w \in Work \ arrived
            /\ arrived' = arrived \cup {w}
            /\ pending' = IF w # "source" \/ background THEN pending \cup {w} ELSE pending
            /\ UNCHANGED <<background, released, slot, done, overtook>>

Release(wanted) == /\ wanted \subseteq (pending \cap Tasks)
                   /\ wanted \ released # {}
                   /\ released' = released \cup wanted
                   /\ UNCHANGED <<background, arrived, pending, slot, done, overtook>>

FreeHttp == /\ slot = "http" /\ arrived = Work /\ released # {}
            /\ slot' = "free"
            /\ UNCHANGED <<background, arrived, pending, released, done, overtook>>

Dispatch(w) ==
    LET passed == w \in Tasks /\ Ready \ Tasks # {}
    IN /\ slot = "free" /\ w \in Ready /\ (TaskFirst \/ ~passed)
       /\ slot' = w /\ pending' = pending \ {w}
       /\ overtook' = (overtook \/ passed)
       /\ UNCHANGED <<background, arrived, released, done>>

Finish == /\ slot \in Work /\ done' = done \cup {slot} /\ slot' = "free"
          /\ UNCHANGED <<background, arrived, pending, released, overtook>>

Progress == \/ \E w \in Work : Admit(w) \/ Dispatch(w)
            \/ \E wanted \in SUBSET Tasks : Release(wanted)
            \/ FreeHttp \/ Finish

Drained == arrived = Work /\ done = Accepted /\ slot = "free"
Next == Progress \/ (Drained /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)

Admission == /\ pending \cup Active \cup done = Accepted
             /\ Cardinality(pending) + Cardinality(Active) + Cardinality(done) = Cardinality(Accepted)
             /\ (Active \cup done) \cap Tasks \subseteq released
OutboxFirst == ~overtook
Idle(all) == slot = "free" /\ (IF all /\ ~IgnoreFuture THEN pending ELSE Ready) = {}
IdleScopes == /\ Idle(TRUE) = (slot = "free" /\ Accepted = done)
              /\ Idle(FALSE) = (slot = "free" /\ (Accepted \ done) \subseteq (Tasks \ released))
Completion == <>Drained
====
