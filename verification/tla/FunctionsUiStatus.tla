--------------------------- MODULE FunctionsUiStatus ---------------------------
EXTENDS Naturals

CONSTANT CountTasksAsEvents
VARIABLES task, event, epoch, successes, dead, failedTasks, history

vars == <<task, event, epoch, successes, dead, failedTasks, history>>
Phases == {"idle", "waiting", "running", "retry"}
Limit == 2

Init ==
    /\ task = "idle"
    /\ event = "idle"
    /\ epoch = 1
    /\ successes = 0
    /\ dead = 0
    /\ failedTasks = 0
    /\ history = 0

TaskStep ==
    /\ task' \in CASE task = "idle" -> {"waiting"}
                 [] task = "waiting" \/ task = "retry" -> {"running"}
                 [] OTHER -> {"retry", "idle"}
    /\ IF task = "running" /\ task' = "idle"
          THEN /\ failedTasks' \in {failedTasks, failedTasks + 1} \cap (0..Limit)
               /\ history' = 1
          ELSE UNCHANGED <<failedTasks, history>>
    /\ UNCHANGED <<event, epoch, successes, dead>>

EventStep ==
    /\ event' \in CASE event = "idle" -> {"waiting"}
                  [] event = "waiting" \/ event = "retry" -> {"running"}
                  [] OTHER -> {"retry", "idle"}
    /\ IF event = "running" /\ event' = "idle"
          THEN /\ \/ /\ successes < Limit
                      /\ successes' = successes + 1
                      /\ UNCHANGED dead
                  \/ /\ dead < Limit
                      /\ dead' = dead + 1
                      /\ UNCHANGED successes
               /\ history' = 1
          ELSE UNCHANGED <<successes, dead, history>>
    /\ UNCHANGED <<task, epoch, failedTasks>>

Reset(clear) ==
    /\ epoch < 3
    /\ epoch' = epoch + 1
    /\ task' = "idle" /\ event' = "idle"
    /\ failedTasks' = 0
    /\ IF clear
          THEN /\ successes' = 0 /\ dead' = 0 /\ history' = 0
          ELSE UNCHANGED <<successes, dead, history>>

Spec == Init /\ [][TaskStep \/ EventStep \/ Reset(TRUE) \/ Reset(FALSE)]_vars
Pending == (IF event = "waiting" THEN 1 ELSE 0) +
           (IF CountTasksAsEvents /\ task = "waiting" THEN 1 ELSE 0)
TasksInFlight == IF task = "idle" THEN 0 ELSE 1
UIEpoch == epoch - 1

TypeOK == /\ task \in Phases /\ event \in Phases /\ epoch \in 1..3
          /\ successes \in 0..Limit /\ dead \in 0..Limit /\ failedTasks \in 0..Limit
          /\ history \in 0..1
TaskIsNotPendingEvent == event = "idle" => Pending = 0
WaitingIsOutstanding == task = "waiting" => TasksInFlight = 1
ZeroBasedEpoch == UIEpoch + 1 = epoch
=============================================================================
