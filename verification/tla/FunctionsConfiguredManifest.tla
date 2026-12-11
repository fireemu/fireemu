------------------------ MODULE FunctionsConfiguredManifest ------------------------
EXTENDS Naturals

Registry == {"discovery", "configured"}
Status == {"starting", "ready", "failed"}
CONSTANT AcceptInvalid
VARIABLES status, inventory, prior, override, matches

vars == <<status, inventory, prior, override, matches>>

Init ==
    /\ status = "starting"
    /\ inventory = "discovery"
    /\ prior = inventory
    /\ override \in BOOLEAN
    /\ matches = FALSE

Hello ==
    /\ status = "starting"
    /\ matches' \in BOOLEAN
    /\ IF ~override \/ matches' \/ AcceptInvalid
          THEN /\ status' = "ready"
               /\ inventory' = IF override THEN "configured" ELSE "discovery"
          ELSE /\ status' = "failed"
               /\ UNCHANGED inventory
    /\ UNCHANGED <<override, prior>>

Restart ==
    /\ status \in {"ready", "failed"}
    /\ status' = "starting"
    /\ prior' = inventory
    /\ matches' = FALSE
    /\ UNCHANGED <<inventory, override>>

Spec == Init /\ [][Hello \/ Restart]_vars
TypeOK == /\ status \in Status /\ inventory \in Registry /\ prior \in Registry
           /\ override \in BOOLEAN /\ matches \in BOOLEAN
PublishOnlyOnMatch == status = "ready" /\ override => matches /\ inventory = "configured"
RejectedLeavesPrior == status = "failed" => inventory = prior
=============================================================================
