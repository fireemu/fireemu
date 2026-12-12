---------------------------- MODULE StorageEventData ----------------------------
EXTENDS Naturals, Sequences

CONSTANT Mode
VARIABLES versioned, subscribed, disposition, step, phase, live, archive, events, batch, read, token, updates
vars == <<versioned, subscribed, disposition, step, phase, live, archive, events, batch, read, token, updates>>

Object(n, d) == [generation |-> n, field |-> d]
Empty == Object(0, "missing")
Old == Object(1, "attachment")
New == Object(2, IF disposition = "missing" THEN "inline" ELSE disposition)
Event(k, obj) == [kind |-> k, data |-> obj]
Final(obj) == Event("finalized", obj)
Remove(obj) == Event(IF versioned THEN "archived" ELSE "deleted", obj)

Init ==
  /\ read = "media" /\ token = FALSE /\ updates = 0
  /\ versioned \in BOOLEAN
  /\ subscribed \in BOOLEAN
  /\ disposition \in {"missing", "empty", "explicit"}
  /\ step = 0 /\ phase = "ready"
  /\ live = Empty /\ archive = <<>>
  /\ events = <<>> /\ batch = <<>>

\* A separate GCS object starts without a download token. A media read precedes two metadata reads.
ReadObject ==
  /\ read # "done"
  /\ LET mint == read # "media" /\ ~token
     IN /\ token' = (token \/ mint)
        /\ updates' = IF subscribed /\ mint /\ Mode # "silent_mint" THEN updates + 1 ELSE updates
  /\ read' = CASE read = "media" -> "metadata" [] read = "metadata" -> "again" [] OTHER -> "done"
  /\ UNCHANGED <<versioned, subscribed, disposition, step, phase, live, archive, events, batch>>

StagePrevious ==
  /\ phase = "ready" /\ step < 3
  /\ batch' = IF subscribed /\ (step = 2 \/ (step = 1 /\ ~versioned /\ Mode # "omit_delete"))
              THEN <<Remove(live)>> ELSE <<>>
  /\ phase' = "previous"
  /\ UNCHANGED <<versioned, subscribed, disposition, step, live, archive, events>>

StageNew ==
  /\ phase = "previous"
  /\ LET obj == IF step = 0 THEN Old ELSE IF Mode = "early_payload" THEN Object(2, disposition) ELSE New
     IN batch' = IF subscribed /\ step < 2 THEN Append(batch, Final(obj)) ELSE batch
  /\ phase' = "new"
  /\ UNCHANGED <<versioned, subscribed, disposition, step, live, archive, events>>

StageArchive ==
  /\ phase = "new"
  /\ batch' = IF step = 1 /\ versioned /\ subscribed THEN Append(batch, Remove(live)) ELSE batch
  /\ phase' = "staged"
  /\ UNCHANGED <<versioned, subscribed, disposition, step, live, archive, events>>

Commit ==
  /\ phase = "staged"
  /\ live' = CASE step = 0 -> Old [] step = 1 -> New [] OTHER -> Empty
  /\ archive' = IF versioned /\ step > 0 THEN Append(archive, live) ELSE archive
  /\ events' = events \o batch
  /\ batch' = <<>> /\ phase' = "ready" /\ step' = step + 1
  /\ UNCHANGED <<versioned, subscribed, disposition>>

Abort ==
  /\ phase # "ready"
  /\ phase' = "ready" /\ batch' = <<>>
  /\ UNCHANGED <<versioned, subscribed, disposition, step, live, archive, events>>

Next == ReadObject
        \/ (read = "done" /\ UNCHANGED <<read, token, updates>>
            /\ (StagePrevious \/ StageNew \/ StageArchive \/ Commit \/ Abort \/ (step = 3 /\ UNCHANGED vars)))
Spec == Init /\ [][Next]_vars

TokenUpdate ==
  /\ token = (read \in {"again", "done"})
  /\ updates = (IF subscribed /\ token THEN 1 ELSE 0)

AtomicStorage ==
  /\ live = CASE step = 0 \/ step = 3 -> Empty [] step = 1 -> Old [] OTHER -> New
  /\ archive = CASE ~versioned \/ step < 2 -> <<>> [] step = 2 -> <<Old>> [] OTHER -> <<Old, New>>
  /\ (phase = "ready" => batch = <<>>)

Expected ==
  LET written == IF versioned THEN <<Final(Old), Final(New), Remove(Old)>>
                 ELSE <<Final(Old), Remove(Old), Final(New)>>
  IN CASE ~subscribed \/ step = 0 -> <<>> [] step = 1 -> <<Final(Old)>>
       [] step = 2 -> written [] OTHER -> Append(written, Remove(New))

EventOrder ==
  /\ Len(events) = Len(Expected)
  /\ \A i \in DOMAIN events : events[i].kind = Expected[i].kind /\ events[i].data.generation = Expected[i].data.generation

EventMetadata ==
  \A i \in DOMAIN events : events[i].data = (IF events[i].data.generation = 1 THEN Old ELSE New)
=================================================================================
