------------------------- MODULE PubSubTransport -------------------------
EXTENDS Naturals

\* Two consecutive children. Each can run topic setup and one seven-request
\* Modify case. Shorter runs may exit after any response.
CONSTANT Fault
Limit == 9
VARIABLES child, phase, owner, sent, read, opened, peerCloses, failed
vars == <<child, phase, owner, sent, read, opened, peerCloses, failed>>

Init ==
    /\ child = 1 /\ phase = "ready" /\ owner = 0
    /\ sent = 0 /\ read = 0 /\ opened = 0 /\ peerCloses = 0
    /\ failed = FALSE

Send ==
    /\ phase = "ready"
    /\ phase' = "waiting"
    /\ sent' = sent + 1
    /\ opened' = IF owner = 0 \/ Fault = "fresh" THEN opened + 1 ELSE opened
    /\ owner' = IF owner = 0 THEN child ELSE owner
    /\ UNCHANGED <<child, read, peerCloses, failed>>

\* Consume success and HTTP error bodies alike. An explicit peer close
\* requires a new connection only if another request follows.
Receive(close) ==
    /\ phase = "waiting"
    /\ owner' = IF close THEN 0 ELSE owner
    /\ peerCloses' = IF close THEN peerCloses + 1 ELSE peerCloses
    /\ read' = read + 1
    /\ phase' \in IF sent = Limit THEN {"exit"} ELSE {"ready", "exit"}
    /\ UNCHANGED <<child, sent, opened, failed>>

\* A transport or decoding exception aborts the comparison.
Fail ==
    /\ phase = "waiting"
    /\ failed' = TRUE
    /\ phase' = IF Fault = "retry" THEN "ready" ELSE "exit"
    /\ UNCHANGED <<child, owner, sent, read, opened, peerCloses>>

Stop ==
    /\ phase = "exit" /\ phase' = "stopped"
    /\ owner' = IF failed /\ Fault = "leak" THEN owner ELSE 0
    /\ UNCHANGED <<child, sent, read, opened, peerCloses, failed>>

Restart ==
    /\ phase = "stopped" /\ child = 1
    /\ child' = 2 /\ phase' = "ready"
    /\ sent' = 0 /\ read' = 0 /\ opened' = 0 /\ peerCloses' = 0
    /\ failed' = FALSE
    /\ UNCHANGED owner

Done == phase = "stopped" /\ child = 2
Step == Send \/ Receive(FALSE) \/ Receive(TRUE) \/ Fail \/ Stop \/ Restart
Next == Step \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

ClosedBeforeStop == phase = "stopped" => owner = 0
LocalConnection == owner \in {0, child} /\ (phase = "waiting" => owner = child)
Sequential == read <= sent /\ sent <= read + 1 /\ sent <= Limit /\ (phase = "ready" => sent = read)
Reuse == phase = "waiting" => opened = 1 + peerCloses
NoRetry == failed => phase \in {"exit", "stopped"}
Finished == <>Done
==========================================================================
