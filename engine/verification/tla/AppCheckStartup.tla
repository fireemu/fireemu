--------------------------- MODULE AppCheckStartup ---------------------------
EXTENDS TLC

CONSTANT Fault
VARIABLES mode, phase, key, worker, cancel, material

vars == <<mode, phase, key, worker, cancel, material>>

Init ==
    /\ mode \in {"off", "explicit", "implicit"}
    /\ phase = "starting"
    /\ key = "empty"
    /\ worker = "none"
    /\ cancel = FALSE
    /\ material = FALSE

Prepare ==
    /\ phase = "starting"
    /\ key = "empty"
    /\ mode # "off"
    /\ key' = "preparing"
    /\ worker' = IF mode = "implicit" THEN "running" ELSE "none"
    /\ UNCHANGED <<mode, phase, cancel, material>>

Finish ==
    /\ key = "preparing"
    /\ (worker = "running" \/ (phase = "starting" /\ mode = "explicit"))
    /\ \E success \in BOOLEAN:
        /\ material' = (success /\ ~cancel)
        /\ key' = IF material' THEN "ready" ELSE "failed"
    /\ worker' = IF worker = "running" THEN "finished" ELSE worker
    /\ UNCHANGED <<mode, phase, cancel>>

Publish ==
    /\ phase = "starting"
    /\ (mode = "off" \/ (mode = "implicit" /\ worker # "none") \/
        (mode = "explicit" /\ (key = "ready" \/ Fault = "early")))
    /\ phase' = "online"
    /\ UNCHANGED <<mode, key, worker, cancel, material>>

Reap ==
    /\ worker = "finished"
    /\ worker' = "joined"
    /\ UNCHANGED <<mode, phase, key, cancel, material>>

Stop ==
    /\ phase \in {"starting", "online"}
    /\ phase' = "stopping"
    /\ cancel' = TRUE
    /\ UNCHANGED <<mode, key, worker, material>>

Destroy ==
    /\ phase = "stopping"
    /\ (worker \in {"none", "joined"} \/ Fault = "unjoined")
    /\ phase' = "stopped"
    /\ key' = "empty"
    /\ material' = FALSE
    /\ UNCHANGED <<mode, worker, cancel>>

Done == phase = "stopped" /\ UNCHANGED vars
Next == Prepare \/ Finish \/ Publish \/ Reap \/ Stop \/ Destroy \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Finish) /\ WF_vars(Reap) /\ WF_vars(Destroy)

ReadyKid == phase = "online" /\ (key = "ready" \/ (Fault = "partial" /\ key = "preparing"))
ReadyIsComplete == ReadyKid => material
ExplicitStartsReady == phase = "online" /\ mode = "explicit" => ReadyKid
StoppedHasNoWorker == phase = "stopped" => worker \in {"none", "joined"}
StopCompletes == (phase = "stopping") ~> (phase = "stopped")
=============================================================================
