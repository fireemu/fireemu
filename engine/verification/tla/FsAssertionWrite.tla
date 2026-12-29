----------------------- MODULE FsAssertionWrite -----------------------
EXTENDS Naturals
CONSTANT EarlyReject
VARIABLES stale, reply, first, writes, refusals
vars == <<stale, reply, first, writes, refusals>>

Init == /\ stale = FALSE /\ reply = "open" /\ first = TRUE
        /\ writes = FALSE /\ refusals = 0

Message(w) ==
    /\ reply \in {"open", "handshake"}
    /\ first' = (reply = "open")
    /\ writes' = w
    /\ UNCHANGED stale
    /\ reply' = IF stale THEN "expired"
                ELSE IF EarlyReject \/ w \/ reply = "handshake" THEN "denied"
                ELSE "handshake"
    /\ refusals' = IF reply' = "denied" THEN refusals + 1 ELSE refusals

Rotate == /\ reply \in {"open", "handshake"}
          /\ stale' = TRUE
          /\ UNCHANGED <<reply, first, writes, refusals>>

Next == Rotate \/ (\E w \in BOOLEAN : Message(w)) \/ (reply \in {"expired", "denied"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Protocol == /\ (reply = "denied") = (refusals = 1)
            /\ (reply = "denied" => ~stale /\ (writes \/ ~first))
            /\ (reply = "handshake" => first /\ ~writes)
            /\ (reply = "expired" => stale)
======================================================================
