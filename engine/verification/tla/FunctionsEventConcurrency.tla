---------------- MODULE FunctionsEventConcurrency ----------------
EXTENDS Naturals, FiniteSets
CONSTANT Bug
VARIABLE state, taskTurn, writer
Events == 1..6
Task == 7
Jobs == Events \cup {Task}
Owner(j) == IF j <= 3 THEN "A" ELSE IF j <= 5 THEN "B" ELSE IF j = 6 THEN "secret" ELSE "task"
Group(j) == {k \in Jobs : Owner(k) = Owner(j)}
Live == {j \in Jobs : state[j] = "run"}
Late == {j \in Jobs : state[j] = "late"}
Busy == Live \cup Late
Limit(j) == IF Owner(j) = "A" THEN 2 ELSE 1
Maximum(j) == IF Owner(j) = "A" THEN 3 ELSE IF Owner(j) = "B" THEN 2 ELSE 1
KeyReady(j) == j # 2 \/ state[1] = "done" \/
    (Bug = "running_only_key" /\ state[1] = "retry") \/
    (Bug = "ignore_late" /\ state[1] = "late")
Held == IF Bug = "exclusive_late" THEN Live ELSE Busy
Eligible(j) ==
    /\ state[j] = "pending"
    /\ Cardinality(Busy) < 4
    /\ j = Task \/ Bug = "no_reserve" \/ Cardinality(Busy \cap Events) < 3
    /\ Bug # "global_serial" \/ Live = {}
    /\ Bug = "over_limit" \/ (Cardinality(Group(j) \cap Live) < Limit(j) /\
                              Cardinality(Group(j) \cap Busy) < Maximum(j))
    /\ KeyReady(j)
Waiting == Eligible(writer) /\ Held # {}
Ready(j) ==
    /\ Eligible(j)
    /\ Bug = "share_exclusive" \/ (writer \notin Held /\ (j # writer \/ Held = {}))
    /\ ~Waiting \/ Bug = "share_exclusive" \/ (Bug = "event_jump" /\ writer = Task /\ j \in Events)
        \/ (Bug = "task_jump" /\ writer = 6 /\ j = Task)
Can(j) == Ready(j) /\ (j = Task \/ ~taskTurn \/ ~Ready(Task) \/ Bug = "starve_task")
Init == writer \in {6, Task} /\ state = [j \in Jobs |-> "pending"] /\ taskTurn = FALSE
Move(j, s) == state' = [state EXCEPT ![j] = s] /\ UNCHANGED taskTurn
Step ==
    \/ \E j \in Jobs :
        \/ Can(j) /\ state' = [state EXCEPT ![j] = "run"] /\ taskTurn' = (j # Task)
        \/ j \in Live /\ Move(j, "retry")
        \/ j \in Live /\ Move(j, "late")
        \/ state[j] = "retry" /\ Move(j, "pending")
        \/ j \in Busy /\ Move(j, "done")
    \/ (\A j \in Jobs : state[j] = "done") /\ UNCHANGED <<state, taskTurn>>
Next == UNCHANGED writer /\ Step
Drain == Waiting => (\A j \in Jobs : ~Can(j))
Independent == (~Waiting /\ Live = {1} /\ Late = {} /\ state[4] = "pending") => Ready(4)
Bound == \A j \in Jobs : Cardinality(Group(j) \cap Live) <= Limit(j) /\
                         Cardinality(Group(j) \cap Busy) <= Maximum(j)
LateOrder == 1 \in Late => 2 \notin Live
RetryOrder == state[1] = "retry" => 2 \notin Live
Reserve == Cardinality(Busy \cap Events) <= 3
Exclusive == writer \in Busy => Busy = {writer}
TaskFair == (taskTurn /\ Ready(Task)) => (\A j \in Events : ~Can(j))
=================================================================
