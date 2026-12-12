---- MODULE FunctionsTaskRunNow ----
EXTENDS Naturals, FiniteSets

CONSTANTS Bypass, Repeat
VARIABLES phase, released, due, token, retryReady, badStart
vars == <<phase, released, due, token, retryReady, badStart>>
Tasks == {1, 2}
Owners == {t \in Tasks : phase[t] \in {"running", "retry", "retried"}}
Waiting == {t \in Tasks : phase[t] = "retry"}
Pending == {t \in Tasks : phase[t] = "pending"}

Init == /\ phase = [t \in Tasks |-> "pending"]
        /\ released = [t \in Tasks |-> 0]
        /\ due = {} /\ token = FALSE /\ retryReady = {} /\ badStart = FALSE

Release(wanted) ==
    LET selected == {t \in wanted \cap Pending : released[t] = 0 \/ Repeat}
    IN /\ selected # {}
       /\ released' = [t \in Tasks |-> IF t \in selected THEN released[t] + 1 ELSE released[t]]
       /\ UNCHANGED <<phase, due, token, retryReady, badStart>>

\* A frozen clock may stay still across arbitrarily many release requests.
Tick == /\ (~token \/ due # Tasks \/ ~(Waiting \subseteq retryReady))
        /\ due' \in {s \in SUBSET Tasks : due \subseteq s}
        /\ token' = TRUE /\ retryReady' = retryReady \cup Waiting
        /\ UNCHANGED <<phase, released, badStart>>

Dispatch(t) ==
    LET first == phase[t] = "pending"
        ready == IF first THEN Owners = {} /\ (t \in due \/ released[t] = 1)
                 ELSE t \in retryReady
    IN /\ first \/ t \in Waiting
       /\ (token /\ ready) \/ (Bypass /\ released[t] > 0)
       /\ badStart' = (badStart \/ ~token \/ ~ready)
       /\ phase' = [phase EXCEPT ![t] = IF first THEN "running" ELSE "retried"]
       /\ token' = FALSE
       /\ UNCHANGED <<released, due, retryReady>>

Finish(t) == /\ phase[t] \in {"running", "retried"}
             /\ phase' \in {[phase EXCEPT ![t] = "done"], [phase EXCEPT ![t] = "retry"]}
             /\ (phase[t] = "retried" => phase'[t] = "done")
             /\ UNCHANGED <<released, due, token, retryReady, badStart>>

Next == \/ \E wanted \in {{1}, {2}, Tasks} : Release(wanted)
        \/ Tick
        \/ \E t \in Tasks : Dispatch(t) \/ Finish(t)
        \/ (Owners = {} /\ Pending = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Admission == ~badStart /\ Cardinality(Owners) <= 1
ReleaseOnce == \A t \in Tasks : released[t] <= 1
====
