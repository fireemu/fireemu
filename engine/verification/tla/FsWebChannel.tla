----------------------------- MODULE FsWebChannel -----------------------------
(* One Firestore WebChannel session (native/services/femu_fs_webchannel.c, reference webchannel.rs `Hub`,
   `Session`, `session_deliver_with_limit`, `acknowledge`, `backchannel_owner`).

   A handshake opens the session. Forward-channel maps carry ids; the stream reads them exactly once and in id
   order (a duplicate or an earlier id is ignored). The server pushes outbound arrays; a back channel commits the
   pending ones, and a newer back channel replaces the held one, which then ends without committing. A client's
   AID acknowledges committed arrays only. Terminate (or an idle timeout) ends the session: nothing is read after.

   Variant names the injected defect TLC must find (FsWebChannel.<variant>.cfg):
     "stale_map"             an earlier map id is read again                  -> InOrderDelivery
     "write_after_terminate" a forward request reaches an ended session       -> NoDeliveryAfterTerminate
     "stale_backchannel"     a replaced back channel stays able to commit     -> OnlyOwnerCommits
     "ack_uncommitted"       an AID past the committed arrays is taken        -> AckWithinCommitted *)
EXTENDS Naturals, Sequences

CONSTANTS MaxMaps, MaxArrays, MaxGen, Variant

VARIABLES state,       \* "none", "open", "terminated"
          nextMap,     \* the next map id the stream reads
          delivered,   \* the map ids the stream read, in order
          lateRead,    \* a map was read after the session ended
          pushed,      \* outbound arrays pushed (ids 1..pushed)
          committed,   \* the last array id a back channel committed
          acked,       \* the last array id the client acknowledged
          gen,         \* the generation of the newest back channel
          held,        \* the generations of back channels still able to answer
          staleCommit  \* a back channel other than the newest committed

vars == <<state, nextMap, delivered, lateRead, pushed, committed, acked, gen, held, staleCommit>>

Max(a, b) == IF a > b THEN a ELSE b

Init == /\ state = "none"
        /\ nextMap = 0
        /\ delivered = <<>>
        /\ lateRead = FALSE
        /\ pushed = 0
        /\ committed = 0
        /\ acked = 0
        /\ gen = 0
        /\ held = {}
        /\ staleCommit = FALSE

Handshake == /\ state = "none"
             /\ state' = "open"
             /\ UNCHANGED <<nextMap, delivered, lateRead, pushed, committed, acked, gen, held, staleCommit>>

\* A forward map with id m. The session lookup refuses an ended session (unless the defect lets it through).
Forward(m) ==
  /\ \/ state = "open"
     \/ state = "terminated" /\ Variant = "write_after_terminate"
  /\ Len(delivered) < MaxMaps + 1
  /\ IF m = nextMap \/ (Variant = "stale_map" /\ m < nextMap)
       THEN /\ delivered' = Append(delivered, m)
            /\ nextMap' = Max(nextMap, m + 1)
            /\ lateRead' = (lateRead \/ state = "terminated")
       ELSE UNCHANGED <<delivered, nextMap, lateRead>>
  /\ UNCHANGED <<state, pushed, committed, acked, gen, held, staleCommit>>

Push == /\ state = "open"
        /\ pushed < MaxArrays
        /\ pushed' = pushed + 1
        /\ UNCHANGED <<state, nextMap, delivered, lateRead, committed, acked, gen, held, staleCommit>>

\* A new back channel replaces the held one (its generation moves on; the old one ends empty).
OpenBack == /\ state = "open"
            /\ gen < MaxGen
            /\ gen' = gen + 1
            /\ held' = IF Variant = "stale_backchannel" THEN held \cup {gen + 1} ELSE {gen + 1}
            /\ UNCHANGED <<state, nextMap, delivered, lateRead, pushed, committed, acked, staleCommit>>

\* A held back channel answers with the pending arrays and commits them.
Commit(g) == /\ state = "open"
             /\ g \in held
             /\ pushed > committed
             /\ committed' = pushed
             /\ held' = held \ {g}
             /\ staleCommit' = (staleCommit \/ g # gen)
             /\ UNCHANGED <<state, nextMap, delivered, lateRead, pushed, acked, gen>>

\* The client's AID: refused past what was committed.
Ack(a) == /\ state = "open"
          /\ a > acked
          /\ (a <= committed \/ Variant = "ack_uncommitted")
          /\ acked' = a
          /\ UNCHANGED <<state, nextMap, delivered, lateRead, pushed, committed, gen, held, staleCommit>>

Terminate == /\ state = "open"
             /\ state' = "terminated"
             /\ held' = {}
             /\ UNCHANGED <<nextMap, delivered, lateRead, pushed, committed, acked, gen, staleCommit>>

\* The idle purge: only a session without a held back channel.
Timeout == /\ state = "open"
           /\ held = {}
           /\ state' = "terminated"
           /\ UNCHANGED <<nextMap, delivered, lateRead, pushed, committed, acked, gen, held, staleCommit>>

Next == \/ Handshake
        \/ \E m \in 0..MaxMaps : Forward(m)
        \/ Push
        \/ OpenBack
        \/ \E g \in 0..MaxGen : Commit(g)
        \/ \E a \in 0..MaxArrays : Ack(a)
        \/ Terminate
        \/ Timeout
        \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

TypeOK == /\ state \in {"none", "open", "terminated"}
          /\ nextMap \in 0..(MaxMaps + 1)
          /\ pushed \in 0..MaxArrays
          /\ committed \in 0..MaxArrays
          /\ acked \in 0..MaxArrays
          /\ held \subseteq 1..MaxGen

InOrderDelivery == \A i \in 1..Len(delivered) : delivered[i] = i - 1
NoDeliveryAfterTerminate == ~lateRead
OnlyOwnerCommits == ~staleCommit
AckWithinCommitted == acked <= committed
CommittedWithinPushed == committed <= pushed
=============================================================================
