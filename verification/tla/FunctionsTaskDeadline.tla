---------------------- MODULE FunctionsTaskDeadline ----------------------
EXTENDS Naturals

CONSTANT RestartOnDeadline
VARIABLES task, ordinary, workerGeneration, crashes
vars == <<task, ordinary, workerGeneration, crashes>>

Init ==
  /\ task = "ready"
  /\ ordinary = "ready"
  /\ workerGeneration = 0
  /\ crashes = 0

Dispatch ==
  /\ task = "ready"
  /\ task' = "running"
  /\ UNCHANGED <<ordinary, workerGeneration, crashes>>

TaskResponse ==
  /\ task = "running"
  /\ task' = "done"
  /\ UNCHANGED <<ordinary, workerGeneration, crashes>>

Deadline ==
  /\ task = "running"
  /\ task' = "expired"
  /\ ordinary' = IF RestartOnDeadline /\ ordinary = "running" THEN "failed" ELSE ordinary
  /\ workerGeneration' = IF RestartOnDeadline THEN workerGeneration + 1 ELSE workerGeneration
  /\ UNCHANGED crashes

StartHttp ==
  /\ ordinary = "ready"
  /\ ordinary' = "running"
  /\ UNCHANGED <<task, workerGeneration, crashes>>

FinishHttp ==
  /\ ordinary = "running"
  /\ ordinary' = "done"
  /\ UNCHANGED <<task, workerGeneration, crashes>>

Crash ==
  /\ crashes = 0
  /\ crashes' = 1
  /\ workerGeneration' = workerGeneration + 1
  /\ ordinary' = IF ordinary = "running" THEN "failed" ELSE ordinary
  /\ task' = IF task = "running" THEN "failed" ELSE task

Idle == UNCHANGED vars
Spec == Init /\ [][Dispatch \/ TaskResponse \/ Deadline \/ StartHttp \/ FinishHttp \/ Crash \/ Idle]_vars
TaskDeadlinePreservesWorker == workerGeneration = crashes
OrdinaryFailureRequiresCrash == ordinary = "failed" => crashes > 0
=============================================================================
