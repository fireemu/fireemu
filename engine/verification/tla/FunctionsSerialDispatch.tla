---------------- MODULE FunctionsSerialDispatch ----------------
EXTENDS Sequences, Naturals
CONSTANT Bug
VARIABLES http, events, taskTurn, last, previous
Init == /\ http \in BOOLEAN
        /\ events = <<"A", "secret", "C">>
        /\ taskTurn \in BOOLEAN
        /\ last = "init" /\ previous = "init"
Blocked == events # <<>> /\ Head(events) = "secret" /\ http
\* A secret task is always queued. Each dispatch includes handler settlement.
Dispatch == \/ /\ http /\ http' = FALSE /\ UNCHANGED <<events, taskTurn, last>>
        \/ /\ ~http /\ (taskTurn \/ events = <<>> \/ Bug = "starve_event")
           /\ last' = "task" /\ taskTurn' = FALSE /\ UNCHANGED <<http, events>>
        \/ /\ events # <<>> /\ ~Blocked /\ (http \/ ~taskTurn)
           /\ events' = Tail(events) /\ last' = Head(events)
           /\ taskTurn' = TRUE /\ UNCHANGED http
        \/ /\ Bug = "jump" /\ Blocked /\ Len(events) = 2
           /\ events' = <<"secret">> /\ last' = "C"
           /\ taskTurn' = TRUE /\ UNCHANGED http
Next == Dispatch /\ previous' = last
EventTurn == events # <<>> => ~(previous = "task" /\ last = "task")
FIFO == last = "C" => events = <<>>
=================================================================
