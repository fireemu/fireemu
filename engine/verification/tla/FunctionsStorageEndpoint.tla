------------------------ MODULE FunctionsStorageEndpoint ------------------------
EXTENDS TLC

CONSTANTS AlwaysShared, AdvertiseExcluded
VARIABLES selected, dedicated, phase, bound, worker, ready
vars == <<selected, dedicated, phase, bound, worker, ready>>
Ports == {"none", "shared", "dedicated"}

Init ==
  /\ selected \in BOOLEAN
  /\ dedicated \in BOOLEAN
  /\ phase = "configured"
  /\ bound = "none"
  /\ worker = "none"
  /\ ready = "none"

Bind ==
  /\ phase = "configured"
  /\ bound' = IF selected /\ dedicated THEN "dedicated" ELSE "none"
  /\ phase' = "bound"
  /\ UNCHANGED <<selected, dedicated, worker, ready>>

Endpoint == IF ~selected THEN "none" ELSE IF bound = "none" THEN "shared" ELSE bound

WorkerEndpoint ==
  IF (selected /\ AlwaysShared) \/ (~selected /\ AdvertiseExcluded) THEN "shared" ELSE Endpoint

StartWorker ==
  /\ phase = "bound"
  /\ worker' = WorkerEndpoint
  /\ phase' = "started"
  /\ UNCHANGED <<selected, dedicated, bound, ready>>

Publish ==
  /\ phase = "started"
  /\ ready' = Endpoint
  /\ phase' = "serving"
  /\ UNCHANGED <<selected, dedicated, bound, worker>>

WorkerExit ==
  /\ phase = "serving"
  /\ phase' = "recovering"
  /\ worker' = "none"
  /\ UNCHANGED <<selected, dedicated, bound, ready>>

ReplaceWorker ==
  /\ phase = "recovering"
  /\ phase' = "serving"
  /\ worker' = WorkerEndpoint
  /\ UNCHANGED <<selected, dedicated, bound, ready>>

Stop ==
  /\ phase \in {"serving", "recovering", "stopped"}
  /\ phase' = "stopped"
  /\ bound' = "none"
  /\ worker' = "none"
  /\ ready' = "none"
  /\ UNCHANGED <<selected, dedicated>>

Next == Bind \/ StartWorker \/ Publish \/ WorkerExit \/ ReplaceWorker \/ Stop
Spec == Init /\ [][Next]_vars

TypeOK == /\ phase \in {"configured", "bound", "started", "serving", "recovering", "stopped"}
          /\ worker \in Ports /\ ready \in Ports /\ bound \in Ports
PublishedEndpoint ==
  /\ phase \in {"started", "serving"} => worker = Endpoint
  /\ phase \in {"serving", "recovering"} => ready = Endpoint
  /\ phase = "recovering" => worker = "none"
  /\ phase \notin {"serving", "recovering"} => ready = "none"
=============================================================================
