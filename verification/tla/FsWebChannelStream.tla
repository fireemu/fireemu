---- MODULE FsWebChannelStream ----
EXTENDS Naturals
CONSTANT AllowStale
(* Issued responses include the handshake. A replacement replays from ack, even when
   the application stream has ended. A keepalive leaves all delivery counters intact. *)
VARIABLES owner, pending, cursor, committed, ack, issued, accepted, ended, stale, heartbeat
vars == <<owner, pending, cursor, committed, ack, issued, accepted, ended, stale, heartbeat>>
Init == /\ owner = 0 /\ pending = 0 /\ cursor = 0 /\ committed = 0
        /\ ack = 0 /\ issued = 0 /\ accepted = 0 /\ ended = FALSE /\ stale = FALSE /\ heartbeat = FALSE
Attach == /\ owner < 3 /\ owner' = owner + 1 /\ cursor' = ack
          /\ UNCHANGED <<pending, committed, ack, issued, accepted, ended, stale>>
Write == /\ ~ended /\ issued < 3
         /\ \E token \in accepted..issued : accepted' = token
         /\ issued' = issued + 1
         /\ UNCHANGED <<owner, pending, cursor, committed, ack, ended, stale>>
Prepare == /\ owner > 0 /\ pending = 0 /\ cursor < issued
           /\ pending' = owner
           /\ UNCHANGED <<owner, cursor, committed, ack, issued, accepted, ended, stale>>
Flush == /\ pending > 0 /\ pending' = 0
         /\ IF owner = pending \/ AllowStale
            THEN /\ cursor' = cursor + 1
                 /\ committed' = IF cursor' > committed THEN cursor' ELSE committed
                 /\ stale' = (pending # owner)
            ELSE UNCHANGED <<cursor, committed, stale>>
         /\ UNCHANGED <<owner, ack, issued, accepted, ended>>
Ack == /\ ack < cursor /\ ack' = cursor
       /\ UNCHANGED <<owner, pending, cursor, committed, issued, accepted, ended, stale>>
Terminate == /\ ~ended /\ ended' = TRUE /\ UNCHANGED <<owner, pending, cursor, committed, ack, issued, accepted, stale>>
Delivery == <<owner, pending, cursor, committed, ack, issued, accepted, ended, stale>>
Keepalive == /\ owner > 0 /\ pending = 0 /\ cursor = issued /\ ~ended
             /\ heartbeat' = ~heartbeat /\ UNCHANGED Delivery
Next == \/ /\ Attach \/ Write \/ Prepare \/ Flush \/ Ack \/ Terminate
           /\ UNCHANGED heartbeat
        \/ Keepalive
        \/ (ended /\ pending = 0 /\ UNCHANGED vars)
Replay == [][owner' # owner => cursor' = ack]_vars
Idle == [][heartbeat' # heartbeat => UNCHANGED Delivery]_vars
OnlyOwner == ~stale
Safe == /\ ack <= cursor /\ cursor <= committed /\ committed <= issued
        /\ (issued = 0 \/ accepted < issued)
====
