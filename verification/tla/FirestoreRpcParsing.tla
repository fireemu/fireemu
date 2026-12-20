--------------------------- MODULE FirestoreRpcParsing ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

\* A finite route buffer and transform budget expose the same boundary branches as the full parser.
CONSTANT Fault
Capacity == 3
Budget == 2
Operations == {1, 2, 5, 6}

VARIABLES parser, events, enabled, stop, mode, count, last, transform
vars == <<parser, events, enabled, stop, mode, count, last, transform>>

Init ==
  /\ parser \in {"route", "write"}
  /\ events = <<>>
  /\ enabled \in IF parser = "route" THEN BOOLEAN ELSE {FALSE}
  /\ stop \in IF parser = "route" THEN 0..Capacity ELSE {0}
  /\ mode = IF enabled THEN 1 ELSE 0
  /\ count = stop
  /\ last = 0
  /\ transform = FALSE

Segment(nul) ==
  LET active == mode = 2 \/ (mode = 1 /\ Len(events) = stop /\ nul)
      fits == IF Fault = "overflow" THEN count <= Capacity ELSE count < Capacity
  IN /\ parser = "route"
     /\ events' = Append(events, nul)
     /\ mode' = IF active THEN (IF fits THEN 2 ELSE 0) ELSE mode
     /\ count' = IF active /\ fits THEN count + 1 ELSE count
     /\ UNCHANGED <<parser, enabled, stop, last, transform>>

\* Zero is an unknown tag or a tag with the wrong wire type. Three and four are metadata and do not select the operation.
Field(tag) ==
  LET select == tag \in Operations /\ (Fault # "first" \/ last = 0)
  IN /\ parser = "write"
     /\ events' = Append(events, tag)
     /\ last' = IF select THEN Len(events') ELSE last
     /\ transform' = IF select THEN tag = 6 ELSE transform
     /\ count' = IF tag = 7 THEN count + 1 ELSE count
     /\ UNCHANGED <<parser, enabled, stop, mode>>

Next ==
  IF Len(events) = 4 THEN UNCHANGED vars
  ELSE (\E nul \in BOOLEAN : Segment(nul)) \/ (\E tag \in 0..7 : Field(tag))

RouteCapacity == parser = "route" => count <= Capacity
RouteCompletion ==
  IF parser = "write" THEN TRUE
  ELSE LET interrupted == IF enabled /\ Len(events) > stop THEN events[stop + 1] ELSE FALSE
       IN /\ count = IF interrupted THEN (IF Len(events) <= Capacity THEN Len(events) ELSE Capacity) ELSE stop
          /\ (mode = 2) = (interrupted /\ Len(events) <= Capacity)

Candidates == {i \in 1..Len(events) : events[i] \in Operations}
Updates == {i \in 1..Len(events) : events[i] = 7}
LastOperation ==
  IF parser = "route" THEN TRUE
  ELSE IF Candidates = {} THEN last = 0 /\ ~transform
       ELSE /\ last \in Candidates
            /\ \A i \in Candidates : i <= last
            /\ transform = (events[last] = 6)

WriteShape ==
  IF parser = "route" THEN TRUE
  ELSE LET allowed == last # 0 /\ count <= Budget /\ (~transform \/ count = 0)
           selected == {i \in Candidates : \A j \in Candidates : i >= j}
           conflict == Updates # {} /\ (\E i \in selected : events[i] = 6)
       IN /\ count = Cardinality(Updates)
          /\ allowed = (selected # {} /\ Cardinality(Updates) <= Budget /\ ~conflict)

Spec == Init /\ [][Next]_vars
=============================================================================
