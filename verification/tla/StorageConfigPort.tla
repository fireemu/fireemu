---------------------------- MODULE StorageConfigPort ----------------------------
EXTENDS TLC
CONSTANT PreferFile
VARIABLES daemon, firebase, flag, selected, free, phase, choice, bound, ready
inputs == <<daemon, firebase, flag, selected, free>>
vars == <<inputs, phase, choice, bound, ready>>

Init ==
  /\ daemon \in {"absent", "auto", "daemon"}
  /\ firebase \in {"absent", "auto", "firebase"}
  /\ flag \in {"absent", "auto", "flag"}
  /\ selected \in BOOLEAN
  /\ free \in BOOLEAN
  /\ phase = "configured"
  /\ choice = daemon
  /\ bound = "none"
  /\ ready = "none"

Resolve ==
  /\ phase = "configured"
  /\ phase' = "resolved"
  /\ choice' = IF flag # "absent" /\ (~PreferFile \/ firebase = "absent") THEN flag
               ELSE IF firebase # "absent" THEN firebase ELSE choice
  /\ UNCHANGED <<inputs, bound, ready>>

Bind ==
  /\ phase = "resolved"
  /\ LET chosen == IF choice = "auto" THEN "allocated" ELSE choice
         busy == selected /\ choice \notin {"auto", "absent"} /\ ~free
     IN /\ phase' = IF busy THEN "failed" ELSE "started"
        /\ bound' = IF busy \/ ~selected \/ choice = "absent" THEN "none" ELSE chosen
  /\ UNCHANGED <<inputs, choice, ready>>

Publish ==
  /\ phase = "started"
  /\ ready' = IF ~selected THEN "none" ELSE IF bound = "none" THEN "shared" ELSE bound
  /\ phase' = "serving"
  /\ UNCHANGED <<inputs, choice, bound>>

Stop ==
  /\ phase \in {"serving", "failed", "stopped"}
  /\ bound' = "none"
  /\ ready' = "none"
  /\ phase' = "stopped"
  /\ UNCHANGED <<inputs, choice>>

Next == Resolve \/ Bind \/ Publish \/ Stop
Winner == IF flag # "absent" THEN flag ELSE IF firebase # "absent" THEN firebase ELSE daemon
Endpoint == IF ~selected THEN "none" ELSE CASE Winner = "absent" -> "shared"
                                           [] Winner = "auto" -> "allocated"
                                           [] OTHER -> Winner
PortChoice == /\ phase # "configured" => choice = Winner
              /\ phase = "failed" => selected /\ ~free /\ Winner \notin {"absent", "auto"}
              /\ phase = "serving" => ready = Endpoint
              /\ phase # "serving" => ready = "none"
              /\ (~selected \/ phase \in {"failed", "stopped"}) => bound = "none"
              /\ ready \notin {"none", "shared"} => ready = bound
=============================================================================
