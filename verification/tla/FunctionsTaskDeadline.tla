---------------------- MODULE FunctionsTaskDeadline ----------------------
EXTENDS Naturals

CONSTANTS RestartOnDeadline, PrematureCap, TimerCap, Duration
VARIABLES task, ordinary, workerGeneration, crashes, elapsed
vars == <<task, ordinary, workerGeneration, crashes, elapsed>>

Init ==
  /\ task = "ready"
  /\ ordinary = "ready"
  /\ workerGeneration = 0
  /\ crashes = 0
  /\ elapsed = 0

Dispatch ==
  /\ task = "ready"
  /\ task' = "running"
  /\ UNCHANGED <<ordinary, workerGeneration, crashes, elapsed>>

TaskResponse ==
  /\ task = "running"
  /\ task' = "done"
  /\ UNCHANGED <<ordinary, workerGeneration, crashes, elapsed>>

Deadline ==
  /\ task = "running"
  /\ elapsed >= IF PrematureCap THEN TimerCap ELSE Duration
  /\ task' = "expired"
  /\ ordinary' = IF RestartOnDeadline /\ ordinary = "running" THEN "failed" ELSE ordinary
  /\ workerGeneration' = IF RestartOnDeadline THEN workerGeneration + 1 ELSE workerGeneration
  /\ UNCHANGED <<crashes, elapsed>>

StartHttp ==
  /\ ordinary = "ready"
  /\ ordinary' = "running"
  /\ UNCHANGED <<task, workerGeneration, crashes, elapsed>>

FinishHttp ==
  /\ ordinary = "running"
  /\ ordinary' = "done"
  /\ UNCHANGED <<task, workerGeneration, crashes, elapsed>>

Crash ==
  /\ crashes = 0
  /\ crashes' = 1
  /\ workerGeneration' = workerGeneration + 1
  /\ ordinary' = IF ordinary = "running" THEN "failed" ELSE ordinary
  /\ task' = IF task = "running" THEN "failed" ELSE task
  /\ UNCHANGED elapsed

Tick ==
  /\ task = "running"
  /\ elapsed < Duration
  /\ elapsed' = elapsed + 1
  /\ UNCHANGED <<task, ordinary, workerGeneration, crashes>>

Idle == UNCHANGED vars
Spec == Init /\ [][Dispatch \/ TaskResponse \/ Deadline \/ StartHttp \/ FinishHttp \/ Crash \/ Tick \/ Idle]_vars
TaskDeadlinePreservesWorker == workerGeneration = crashes
OrdinaryFailureRequiresCrash == ordinary = "failed" => crashes > 0
NeverPremature == task = "expired" => elapsed >= Duration
=============================================================================
