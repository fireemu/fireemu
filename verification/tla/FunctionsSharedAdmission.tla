------------------------ MODULE FunctionsSharedAdmission ------------------------
EXTENDS Naturals
CONSTANTS BypassHttp, RestartOnTimeout
VARIABLES task, bg, http, auth, preserved
vars == <<task, bg, http, auth, preserved>>
Flag(x) == IF x THEN 1 ELSE 0
Occupied == Flag(task) + Flag(bg # "none") + Flag(http) + Flag(auth)
Init ==
  /\ task = FALSE
  /\ bg = "none"
  /\ http = FALSE
  /\ auth = FALSE
  /\ preserved = TRUE
TaskStart ==
  /\ ~task /\ Occupied < 2
  /\ task' = TRUE
  /\ UNCHANGED <<bg, http, auth, preserved>>
TaskFinish ==
  /\ task
  /\ task' = FALSE
  /\ UNCHANGED <<bg, http, auth, preserved>>
EventStart ==
  /\ bg = "none" /\ Occupied < 2
  /\ bg' = "running"
  /\ UNCHANGED <<task, http, auth, preserved>>
EventTimeout ==
  /\ bg = "running"
  /\ bg' = "timedout"
  /\ task' = IF RestartOnTimeout THEN FALSE ELSE task
  /\ preserved' = (~task \/ task')
  /\ UNCHANGED <<http, auth>>
EventResult ==
  /\ bg # "none"
  /\ bg' = "none"
  /\ UNCHANGED <<task, http, auth, preserved>>
Http ==
  /\ http \/ Occupied < 2 \/ BypassHttp
  /\ http' = ~http
  /\ UNCHANGED <<task, bg, auth, preserved>>
Auth ==
  /\ auth \/ Occupied < 2
  /\ auth' = ~auth
  /\ UNCHANGED <<task, bg, http, preserved>>
Next == TaskStart \/ TaskFinish \/ EventStart \/ EventTimeout \/ EventResult \/ Http \/ Auth
Spec == Init /\ [][Next]_vars
SharedCapacity == Occupied <= 2
PreservesTask == preserved
=============================================================================
