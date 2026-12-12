------------------------- MODULE AuthBatchTransport -------------------------
EXTENDS Naturals

\* Two consecutive emulator lifetimes, each with up to two sequential POSTs.
CONSTANT LeakOnFailure
VARIABLES instance, phase, owner, sent, consumed, connections, previous
vars == <<instance, phase, owner, sent, consumed, connections, previous>>

Init ==
    /\ instance = 1 /\ owner = 0
    /\ phase = "ready" /\ previous = "none"
    /\ sent = 0 /\ consumed = 0 /\ connections = 0

Post ==
    /\ phase = "ready"
    /\ phase' = "waiting"
    /\ sent' = sent + 1
    /\ connections' = IF owner = 0 THEN connections + 1 ELSE connections
    /\ owner' = IF owner = 0 THEN instance ELSE owner
    /\ UNCHANGED <<instance, consumed, previous>>

\* Either HTTP status can have a complete JSON response. The peer chooses persistence.
Read ==
    /\ phase = "waiting"
    /\ previous' \in {"keep", "close"}
    /\ owner' = IF previous' = "close" THEN 0 ELSE owner
    /\ consumed' = consumed + 1
    /\ phase' = IF sent = 2 THEN "exit" ELSE "ready"
    /\ UNCHANGED <<instance, sent, connections>>

\* Transport or decoding errors leave the request without a usable result.
Fail ==
    /\ phase = "waiting"
    /\ previous' = "failed" /\ phase' = "exit"
    /\ UNCHANGED <<instance, owner, sent, consumed, connections>>

Stop ==
    /\ phase = "exit" /\ phase' = "stopped"
    /\ owner' = IF LeakOnFailure /\ previous = "failed" THEN owner ELSE 0
    /\ UNCHANGED <<instance, sent, consumed, connections, previous>>

Restart ==
    /\ phase = "stopped" /\ instance = 1
    /\ instance' = 2
    /\ phase' = "ready" /\ previous' = "none"
    /\ sent' = 0 /\ consumed' = 0 /\ connections' = 0
    /\ UNCHANGED owner

Done == phase = "stopped" /\ instance = 2
Step == Post \/ Read \/ Fail \/ Stop \/ Restart
Next == Step \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

ClosedBeforeStop == phase = "stopped" => owner = 0
LocalConnection == owner \in {0, instance}
Sequential == consumed <= sent /\ sent <= consumed + 1 /\ sent <= 2
NoRetry == previous = "failed" => phase \in {"exit", "stopped"}
PeerPolicy == phase = "waiting" =>
    connections = (IF previous = "keep" THEN 1 ELSE sent)
Finished == <>Done
=============================================================================
