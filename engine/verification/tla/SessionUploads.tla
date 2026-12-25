---- MODULE SessionUploads ----
(* Resumable uploads and the Firestore Admin catalog of two sessions of one daemon. A reset, restore or delete of a
   session ends its own uploads only; an upload lives `Lifetime` ticks; the store skips its expiry scan until the oldest
   upload it knows of is over; a restore brings the captured catalog back. *)
EXTENDS Naturals
CONSTANT ClearAll, KeepOwn, SkipCatalog, LateScan
VARIABLES now, upload, oldest, epoch, catalog, saved, safe
vars == <<now, upload, oldest, epoch, catalog, saved, safe>>
Sessions == {"default", "named"}
End == 4
Lifetime == 1
None == [open |-> FALSE, at |-> 0, epoch |-> 0]
Over(u) == u.open /\ now - u.at > Lifetime
Min(S) == CHOOSE x \in S : \A y \in S : x <= y

Init == /\ now = 0 /\ upload = [s \in Sessions |-> None] /\ oldest = 0 /\ epoch = [s \in Sessions |-> 0]
        /\ catalog = [s \in Sessions |-> 0] /\ saved = [s \in Sessions |-> 0] /\ safe = TRUE

(* What the uploads and the watermark are once a request has made the store look for expired ones. *)
Scanned == IF now - oldest <= Lifetime THEN upload
           ELSE [s \in Sessions |-> IF Over(upload[s]) THEN None ELSE upload[s]]
Watermark == IF now - oldest <= Lifetime THEN oldest
             ELSE IF LateScan THEN now
             ELSE Min({now} \cup {Scanned[s].at : s \in {t \in Sessions : Scanned[t].open}})

Tick == now < End /\ now' = now + 1 /\ UNCHANGED <<upload, oldest, epoch, catalog, saved, safe>>
Start(s) == /\ ~Scanned[s].open
            /\ upload' = [Scanned EXCEPT ![s] = [open |-> TRUE, at |-> now, epoch |-> epoch[s]]]
            /\ oldest' = Watermark
            /\ UNCHANGED <<now, epoch, catalog, saved, safe>>
(* The last chunk commits an object into what the session is now. *)
Finish(s) == /\ Scanned[s].open
             /\ safe' = (safe /\ ~Over(upload[s]) /\ upload[s].epoch = epoch[s])
             /\ upload' = [Scanned EXCEPT ![s] = None] /\ oldest' = Watermark
             /\ UNCHANGED <<now, epoch, catalog, saved>>
Cleared(s) == [t \in Sessions |-> IF (t = s /\ ~KeepOwn) \/ ClearAll THEN None ELSE upload[t]]
Others(s) == \A t \in Sessions \ {s} : Cleared(s)[t] = upload[t]
Configure(s) == /\ catalog' = [catalog EXCEPT ![s] = 1 - @]
                /\ UNCHANGED <<now, upload, oldest, epoch, saved, safe>>
Capture(s) == saved' = [saved EXCEPT ![s] = catalog[s]] /\ UNCHANGED <<now, upload, oldest, epoch, catalog, safe>>
Reset(s) == /\ epoch[s] < 2 /\ epoch' = [epoch EXCEPT ![s] = @ + 1]
            /\ upload' = Cleared(s) /\ catalog' = [catalog EXCEPT ![s] = 0]
            /\ safe' = (safe /\ Others(s)) /\ UNCHANGED <<now, oldest, saved>>
Restore(s) == /\ epoch[s] < 2 /\ epoch' = [epoch EXCEPT ![s] = @ + 1]
              /\ upload' = Cleared(s)
              /\ catalog' = IF SkipCatalog THEN catalog ELSE [catalog EXCEPT ![s] = saved[s]]
              /\ safe' = (safe /\ Others(s) /\ catalog'[s] = saved[s])
              /\ UNCHANGED <<now, oldest, saved>>
Next == Tick \/ \E s \in Sessions : \/ Start(s) \/ Finish(s) \/ Configure(s) \/ Capture(s) \/ Reset(s) \/ Restore(s)

(* No expired or replaced session's upload commits, no operation reaches another session, and a restore restores. *)
Isolation == safe
====
