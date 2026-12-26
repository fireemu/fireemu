------------------------- MODULE FsDeliveryWindow -------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES sent, ack, held, paused, live, due, other
vars == <<sent, ack, held, paused, live, due, other>>
Init == /\ sent = 0 /\ ack = 0 /\ held = TRUE /\ paused = TRUE /\ live = TRUE /\ due = FALSE /\ other = TRUE
Send == /\ held /\ sent < 4 /\ sent' = sent + 1
        /\ held' = (Fault = "window" \/ sent' - ack < 2)
        /\ UNCHANGED <<ack, paused, live, due, other>>
Reconnect == /\ ~held /\ held' = TRUE /\ ack' = sent
             /\ UNCHANGED <<sent, paused, live, due, other>>
Notify == /\ live /\ due' = paused
          /\ live' = (paused /\ Fault # "free")
          /\ UNCHANGED <<sent, ack, held, paused, other>>
Resume == /\ paused /\ paused' = FALSE /\ due' = FALSE /\ live' = (live /\ ~due)
          /\ UNCHANGED <<sent, ack, held, other>>
Clear == /\ other' = (other /\ Fault # "clear")
         /\ UNCHANGED <<sent, ack, held, paused, live, due>>
Next == Send \/ Reconnect \/ Notify \/ Resume \/ Clear
Bound == sent - ack <= 2
Lifetime == paused => live
Isolation == other
=============================================================================
