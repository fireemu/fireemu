---------------------------- MODULE StorageConfigPort ----------------------------
EXTENDS TLC
CONSTANTS PreferFile, ShareDefault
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
               ELSE IF firebase # "absent" THEN firebase
               ELSE IF choice # "absent" \/ ShareDefault THEN choice ELSE "default"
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
Winner == IF flag # "absent" THEN flag ELSE IF firebase # "absent" THEN firebase
          ELSE IF daemon # "absent" THEN daemon ELSE "default"
Endpoint == IF ~selected THEN "none" ELSE IF Winner = "auto" THEN "allocated" ELSE Winner
PortChoice == /\ phase # "configured" => choice = Winner
              /\ phase = "failed" => selected /\ ~free /\ Winner \notin {"absent", "auto"}
              /\ phase = "serving" => ready = Endpoint
              /\ phase # "serving" => ready = "none"
              /\ (~selected \/ phase \in {"failed", "stopped"}) => bound = "none"
              /\ ready # "none" => ready = bound
=============================================================================
