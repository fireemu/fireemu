----------------------- MODULE StorageCopyGeneration -----------------------
EXTENDS Naturals

(* Both GCS verbs read a source before publishing the copy. Generation 1 is archived,
   2 is live or archived by a plain delete, and 3 belongs to another name. *)
CONSTANT IgnoreSelector
VARIABLES profile, selector, deleted, sameName, phase, selected, status, live, archive, events
vars == <<profile, selector, deleted, sameName, phase, selected, status, live, archive, events>>

None == 0
NewGeneration == 4
InitialLive == IF deleted THEN None ELSE 2
InitialArchive == IF deleted THEN {1, 2} ELSE {1}
Destination == IF sameName THEN "source" ELSE "other"
InitialStore == [source |-> InitialLive, other |-> 3]

Init ==
  /\ profile \in {"strict", "emulator"}
  /\ selector \in {"omitted", "old", "latest", "missing", "invalid", "latestThenOld", "oldThenInvalid"}
  /\ deleted \in BOOLEAN
  /\ sameName \in BOOLEAN
  /\ phase = "start"
  /\ selected = None
  /\ status = 0
  /\ live = InitialStore
  /\ archive = InitialArchive
  /\ events = <<>>

Read ==
  /\ phase = "start"
  /\ LET last == CASE selector = "latestThenOld" -> "old"
                   [] selector = "oldThenInvalid" -> "invalid"
                   [] OTHER -> selector
         param == IF IgnoreSelector /\ profile = "emulator" THEN "omitted" ELSE last
         number == CASE param = "omitted" -> live.source
                     [] param = "old" -> 1
                     [] param = "latest" -> 2
                     [] OTHER -> 3
     IN /\ selected' = IF number \in archive \cup {live.source} THEN number ELSE None
        /\ status' = IF param = "invalid" THEN 400 ELSE IF selected' = None THEN 404 ELSE 200
  /\ phase' = IF status' = 200 THEN "publish" ELSE "done"
  /\ UNCHANGED <<profile, selector, deleted, sameName, live, archive, events>>

Publish ==
  /\ phase = "publish"
  /\ live' = [live EXCEPT ![Destination] = NewGeneration]
  /\ LET previous == live[Destination] IN
     /\ archive' = IF previous = None THEN archive ELSE archive \cup {previous}
     /\ events' = IF previous = None THEN <<NewGeneration>> ELSE <<NewGeneration, previous>>
  /\ phase' = "done"
  /\ UNCHANGED <<profile, selector, deleted, sameName, selected, status>>

Next == Read \/ Publish \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

Selection ==
  phase # "start" =>
    CASE selector \in {"invalid", "oldThenInvalid"} -> status = 400
      [] selector = "missing" \/ (selector = "omitted" /\ deleted) -> status = 404
      [] OTHER -> status = 200 /\ selected = (IF selector \in {"old", "latestThenOld"} THEN 1 ELSE 2)

NoWriteOnError ==
  status \in {400, 404} => live = InitialStore /\ archive = InitialArchive /\ events = <<>>

Publication ==
  (phase = "done" /\ status = 200) =>
    /\ live[Destination] = NewGeneration
    /\ live[IF sameName THEN "other" ELSE "source"] = (IF sameName THEN 3 ELSE InitialLive)
    /\ archive = (IF sameName THEN {1, 2} ELSE InitialArchive \cup {3})
    /\ events = (IF sameName /\ deleted THEN <<4>> ELSE <<4, IF sameName THEN 2 ELSE 3>>)
============================================================================
