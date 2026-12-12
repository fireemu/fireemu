---------------------- MODULE FunctionsOutboxResources ----------------------
EXTENDS Naturals, FiniteSets

CONSTANTS CountTasks, OmitRetry
VARIABLES events, task
vars == <<events, task>>

EventIds == 1..2
EventPhases == {"absent", "reserved", "pending", "leased", "running", "retry", "done"}
TaskPhases == {"absent", "pending", "running", "retry", "done"}
Present(phase) == phase \in {"pending", "leased", "running", "retry"}
Reserved == {id \in EventIds : events[id] = "reserved"}
Active == {id \in EventIds : Present(events[id])}
Observable == Reserved = {}

Init ==
  /\ events = [id \in EventIds |-> "absent"]
  /\ task = "absent"

Reserve(id) ==
  /\ events[id] \in {"absent", "done"}
  /\ events' = [events EXCEPT ![id] = "reserved"]
  /\ UNCHANGED task

CloseReservation(phase) ==
  /\ Reserved # {}
  /\ events' = [id \in EventIds |-> IF id \in Reserved THEN phase ELSE events[id]]
  /\ UNCHANGED task

MoveEvent(id) ==
  /\ Observable
  /\ LET targets == CASE events[id] = "pending" -> {"leased"}
                      [] events[id] = "leased" -> {"running"}
                      [] events[id] = "running" -> {"retry", "done"}
                      [] events[id] = "retry" -> {"pending"}
                      [] OTHER -> {}
     IN \E target \in targets : events' = [events EXCEPT ![id] = target]
  /\ UNCHANGED task

MoveTask ==
  /\ Observable
  /\ task' \in CASE task \in {"absent", "done"} -> {"pending"}
                 [] task \in {"pending", "retry"} -> {"running"}
                 [] OTHER -> {"retry", "done"}
  /\ UNCHANGED events

Reset ==
  /\ Observable
  /\ events' = [id \in EventIds |-> "absent"]
  /\ task' = "absent"

Next ==
  \/ \E id \in EventIds : Reserve(id) \/ MoveEvent(id)
  \/ CloseReservation("pending") \/ CloseReservation("absent")
  \/ MoveTask \/ Reset

Spec == Init /\ [][Next]_vars

ReferenceCount == Cardinality({id \in EventIds : events[id] \notin {"absent", "done"}})
ReportingEvents == {id \in Active : ~OmitRetry \/ events[id] # "retry"}
NativeCount == Cardinality(ReportingEvents) + (IF CountTasks /\ Present(task) THEN 1 ELSE 0)

TypeOK == events \in [EventIds -> EventPhases] /\ task \in TaskPhases
ReservationCharged == ReferenceCount = Cardinality(Active) + Cardinality(Reserved)
PublicCountsAgree == Observable => NativeCount = ReferenceCount
=============================================================================
