---- MODULE FunctionsRetryIdle ----
EXTENDS Naturals

CONSTANTS DropEvent, CountEarly, SkipDue
VARIABLES phase, now
vars == <<phase, now>>

Kinds == {"event", "task"}
Deadline == 2
Init == /\ phase \in [Kinds -> {"absent", "attempt"}]
        /\ now = 0

Fail(kind) == /\ phase[kind] = "attempt"
              /\ phase' = [phase EXCEPT ![kind] = "waiting"]
              /\ UNCHANGED now
Tick == /\ now < Deadline
        /\ \A k \in Kinds : phase[k] # "attempt"
        /\ now' = now + 1
        /\ UNCHANGED phase
Dispatch(kind) == /\ phase[kind] = "waiting" /\ now >= Deadline
                  /\ phase' = [phase EXCEPT ![kind] = "running"]
                  /\ UNCHANGED now
Finish(kind) == /\ phase[kind] = "running"
                /\ phase' = [phase EXCEPT ![kind] = "done"]
                /\ UNCHANGED now

Open == {k \in Kinds : phase[k] \notin {"absent", "done"}}
Progress == Tick \/ \E k \in Kinds : Fail(k) \/ Dispatch(k) \/ Finish(k)
Next == Progress \/ (Open = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)

\* The runtime removes only deferred tasks from the counters tested for settlement.
Exclude(k) ==
  /\ phase[k] = "waiting"
  /\ IF k = "event" THEN DropEvent
     ELSE ~CountEarly /\ (now < Deadline \/ (SkipDue /\ now = Deadline))
Idle(all) == \A k \in Open : ~all /\ Exclude(k)
AllScopes == Idle(TRUE) = (Open = {})
EventWait == "event" \in Open => ~Idle(FALSE)
FutureTask == (Open = {"task"} /\ phase["task"] = "waiting" /\ now < Deadline) => Idle(FALSE)
DueTask == ("task" \in Open /\ now >= Deadline) => ~Idle(FALSE)
Runnable == Idle(FALSE) = ("event" \notin Open /\
                           ("task" \notin Open \/ (phase["task"] = "waiting" /\ now < Deadline)))
Drains == <>(Idle(TRUE) /\ Idle(FALSE))
====
