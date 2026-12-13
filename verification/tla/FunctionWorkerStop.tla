-------------------------- MODULE FunctionWorkerStop --------------------------
EXTENDS Naturals

CONSTANT Fault
Calls == {1, 2}

VARIABLES life, worker, generation, registered, wake, jobs, target, owed, sent, fence
vars == <<life, worker, generation, registered, wake, jobs, target, owed, sent, fence>>

Accepted == {i \in Calls : jobs[i] # "unused"}
Pending == {i \in Calls : jobs[i] = "pending"}
Running == life = "open"

Init ==
    /\ life = "open" /\ worker = "starting" /\ generation = 1
    /\ registered = TRUE /\ wake = FALSE
    /\ jobs = [i \in Calls |-> "unused"] /\ target = [i \in Calls |-> 0]
    /\ owed = {} /\ sent = {}
    /\ fence = [accepted |-> {}, sent |-> {}, generation |-> 0]

\* A second frame may already be buffered when the first asks for shutdown.
Input(i) ==
    /\ Running \/ (life = "stopping" /\ Fault = "input")
    /\ jobs[i] = "unused"
    /\ jobs' = [jobs EXCEPT ![i] = "waiting"]
    /\ UNCHANGED <<life, worker, generation, registered, wake, target, owed, sent, fence>>

Ready ==
    /\ Running /\ worker = "starting"
    /\ worker' = "ready"
    /\ UNCHANGED <<life, generation, registered, wake, jobs, target, owed, sent, fence>>

\* The continuation of await can run after failure, even after a replacement is ready.
Acquire(i) ==
    /\ Running /\ jobs[i] = "waiting" /\ worker = "ready"
    /\ jobs' = [jobs EXCEPT ![i] = "held"]
    /\ target' = [target EXCEPT ![i] = generation]
    /\ UNCHANGED <<life, worker, generation, registered, wake, owed, sent, fence>>

Invoke(i) ==
    /\ life # "closed" /\ jobs[i] = "held"
    /\ LET available == Running /\ registered /\ worker = "ready"
           live == available /\ (target[i] = generation \/ Fault = "stale")
           failed == Running /\ worker = "gone" /\ Fault = "invoke"
       IN jobs' = [jobs EXCEPT ![i] = IF live \/ failed THEN "pending" ELSE "rejected"]
    /\ UNCHANGED <<life, worker, generation, registered, wake, target, owed, sent, fence>>

Complete(i) ==
    /\ Running /\ worker = "ready" /\ i \in Pending
    /\ jobs' = [jobs EXCEPT ![i] = "resolved"]
    /\ UNCHANGED <<life, worker, generation, registered, wake, target, owed, sent, fence>>

Send(i) ==
    /\ Running \/ (life = "stopping" /\ Fault = "send")
    /\ jobs[i] \in {"resolved", "rejected"} /\ i \notin sent
    /\ sent' = sent \cup {i}
    /\ UNCHANGED <<life, worker, generation, registered, wake, jobs, target, owed, fence>>

\* Manifest mismatch, process exit, broken IPC and shutdown retire the child synchronously.
Retire ==
    /\ worker' = "gone"
    /\ registered' = (Fault = "manifest" /\ worker = "starting" /\ life' = "open")
    /\ owed' = owed \cup Pending
    /\ jobs' = [i \in Calls |-> IF jobs[i] \in {"waiting", "pending"}
                                  /\ ~(Fault = "pending" /\ Pending = Calls /\ i = 2)
                               THEN "rejected" ELSE jobs[i]]
    /\ UNCHANGED <<generation, target, sent>>

Fail ==
    /\ Running /\ registered
    /\ UNCHANGED <<life, wake, fence>>
    /\ Retire

Delay ==
    /\ Running /\ ~registered /\ generation = 1 /\ ~wake
    /\ \E i \in Calls : jobs[i] = "waiting"
    /\ wake' = TRUE
    /\ UNCHANGED <<life, worker, generation, registered, jobs, target, owed, sent, fence>>

\* A queued backoff continuation may wake after shutdown has begun.
Wake ==
    /\ wake /\ life # "closed"
    /\ wake' = FALSE
    /\ IF Running \/ Fault = "restart"
       THEN /\ generation' = generation + 1 /\ worker' = "starting" /\ registered' = TRUE
       ELSE UNCHANGED <<generation, worker, registered>>
    /\ UNCHANGED <<life, jobs, target, owed, sent, fence>>

Stop ==
    /\ Running /\ life' = "stopping"
    /\ fence' = [accepted |-> Accepted, sent |-> sent, generation |-> generation]
    /\ UNCHANGED wake
    /\ Retire

Exit ==
    /\ life = "stopping" /\ life' = "closed" /\ wake' = FALSE
    /\ UNCHANGED <<worker, generation, registered, jobs, target, owed, sent, fence>>

Next == Ready \/ Fail \/ Delay \/ Wake \/ Stop \/ Exit \/ (life = "closed" /\ UNCHANGED vars)
        \/ (\E i \in Calls : Input(i) \/ Acquire(i) \/ Invoke(i) \/ Complete(i) \/ Send(i))
Spec == Init /\ [][Next]_vars /\ WF_vars(Exit)

NoDeadEntry == registered = (worker \in {"starting", "ready"})
AllRejected == \A i \in owed : jobs[i] = "rejected"
CurrentWorker == \A i \in Pending : Running /\ worker = "ready" /\ target[i] = generation
NoRestart == ~Running => (~registered /\ generation = fence.generation)
NoInput == ~Running => Accepted = fence.accepted
NoSend == ~Running => sent = fence.sent
StopCompletes == (life = "stopping") ~> (life = "closed")
=============================================================================
