---- MODULE TextCatalog ----
(* The Enterprise text indexes of two sessions: what an index file defined (F), what the control API added to
   session "a" (X, Y) and to session "b" (Z). One request runs at a time and publishes a whole catalog.
   Bug names one broken rule; each negative .cfg turns one on and TLC must find the violation. *)
EXTENDS Naturals
CONSTANTS Bug, MaxGeneration, MaxLoads

Ids == {"F", "X", "Y", "Z"}
Owner(i) == IF i = "Z" THEN "b" ELSE "a"
File(i) == i = "F"
Clearing(s) == IF s = "a" THEN "clear-a" ELSE "clear-b"
Absent == [state |-> "ABSENT", generation |-> 0]
Build(s, g) == [state |-> s, generation |-> g]

VARIABLES catalog,    (* what queries and requests read *)
          generation, (* the last build number that was given out *)
          top,        (* history: the largest number ever given out *)
          loads,      (* how many times the index file was read again *)
          saved,      (* session a's snapshot, or no snapshot *)
          request,    (* "idle" or "checking": a :load whose last entry is not judged yet *)
          before,     (* history: the catalog and the number before the last step *)
          op          (* history: what the last step was *)
vars == <<catalog, generation, top, loads, saved, request, before, op>>

NoSnapshot == [taken |-> FALSE, entries |-> [i \in Ids |-> Absent], generation |-> 0, loads |-> 0]
Max(x, y) == IF x > y THEN x ELSE y

Init ==
  /\ catalog = [i \in Ids |-> IF File(i) THEN Build("READY", 1) ELSE Absent]
  /\ generation = 1 /\ top = 1 /\ loads = 0
  /\ saved = NoSnapshot /\ request = "idle"
  /\ before = [catalog |-> catalog, generation |-> 1] /\ op = "init"

Step(name, next, number) ==
  /\ catalog' = next
  /\ generation' = number
  /\ top' = Max(top, number)
  /\ before' = [catalog |-> catalog, generation |-> generation]
  /\ op' = name

(* POST /text-indexes for one entry of either session. *)
Create(i) ==
  /\ request = "idle" /\ ~File(i) /\ catalog[i] = Absent /\ generation < MaxGeneration
  /\ \E s \in {"CREATING", "READY"} :
       Step("create", [catalog EXCEPT ![i] = Build(s, generation + 1)], generation + 1)
  /\ UNCHANGED <<loads, saved, request>>

(* POST :load of X and Y. The last entry is judged after the first was read. *)
LoadBegin ==
  /\ request = "idle" /\ catalog["X"] = Absent /\ catalog["Y"] = Absent /\ generation + 2 <= MaxGeneration
  /\ request' = "checking"
  /\ catalog' = IF Bug = "early" THEN [catalog EXCEPT !["X"] = Build("READY", generation + 1)] ELSE catalog
  /\ before' = [catalog |-> catalog, generation |-> generation] /\ op' = "loading"
  /\ UNCHANGED <<generation, top, loads, saved>>
LoadRefuse ==
  /\ request = "checking" /\ request' = "idle" /\ op' = "refused"
  /\ UNCHANGED <<catalog, generation, top, loads, saved, before>>
LoadPublish ==
  /\ request = "checking" /\ request' = "idle"
  /\ Step("load", [catalog EXCEPT !["X"] = Build("READY", generation + 1), !["Y"] = Build("READY", generation + 2)],
          generation + 2)
  /\ UNCHANGED <<loads, saved>>

(* :failBuild, :repair and :completeBackfill. *)
Fail(i) ==
  /\ request = "idle" /\ catalog[i].state \in {"CREATING", "READY"}
  /\ Step("fail", [catalog EXCEPT ![i].state = "NEEDS_REPAIR"], generation)
  /\ UNCHANGED <<loads, saved, request>>
Repair(i) ==
  /\ request = "idle" /\ catalog[i].state = "NEEDS_REPAIR" /\ generation < MaxGeneration
  /\ Step("repair", [catalog EXCEPT ![i] = Build("CREATING", IF Bug = "revive" THEN @.generation ELSE generation + 1)],
          generation + 1)
  /\ UNCHANGED <<loads, saved, request>>
Complete(i) ==
  /\ request = "idle"
  /\ catalog[i].state \in (IF Bug = "skiprepair" THEN {"CREATING", "NEEDS_REPAIR"} ELSE {"CREATING"})
  /\ Step("complete", [catalog EXCEPT ![i].state = "READY"], generation)
  /\ UNCHANGED <<loads, saved, request>>

(* The index file is edited while the daemon runs. Only its own definitions are replaced. *)
Reload ==
  /\ request = "idle" /\ loads < MaxLoads /\ generation < MaxGeneration
  /\ LET number == IF Bug = "renumber" THEN 1 ELSE generation + 1 IN
     Step("reload", [i \in Ids |-> IF File(i) THEN Build("READY", number)
                                   ELSE IF Bug = "dropapi" THEN Absent ELSE catalog[i]], number)
  /\ loads' = loads + 1
  /\ UNCHANGED <<saved, request>>

(* Reset, and deletion of a named session: what is left for a later session of the same project. A changed file entry
   goes back to its declared state as a new build. *)
Clear(session) ==
  LET changed == catalog["F"].state # "READY" /\ Owner("F") = session IN
  /\ request = "idle" /\ (~changed \/ generation < MaxGeneration)
  /\ Step(Clearing(session),
          [i \in Ids |-> IF Owner(i) # session /\ Bug # "clearall" THEN catalog[i]
                         ELSE IF ~File(i) THEN (IF Bug = "keepstale" THEN catalog[i] ELSE Absent)
                         ELSE IF changed THEN Build("READY", generation + 1) ELSE catalog[i]],
          IF changed THEN generation + 1 ELSE generation)
  /\ UNCHANGED <<loads, saved, request>>

Capture ==
  /\ request = "idle"
  /\ saved' = [taken |-> TRUE, generation |-> generation, loads |-> loads,
               entries |-> [i \in Ids |-> IF Owner(i) = "a" \/ Bug = "restoreall" THEN catalog[i] ELSE Absent]]
  /\ before' = [catalog |-> catalog, generation |-> generation] /\ op' = "capture"
  /\ UNCHANGED <<catalog, generation, top, loads, request>>
Restore ==
  /\ request = "idle" /\ saved.taken
  /\ Step("restore",
          [i \in Ids |-> IF Owner(i) # "a" /\ Bug # "restoreall" THEN catalog[i]
                         ELSE IF File(i) /\ saved.loads # loads /\ Bug # "stalefile" THEN catalog[i]
                         ELSE saved.entries[i]],
          IF Bug = "rewind" THEN saved.generation ELSE Max(generation, saved.generation))
  /\ UNCHANGED <<loads, saved, request>>

Next ==
  \/ \E i \in Ids : Create(i) \/ Fail(i) \/ Repair(i) \/ Complete(i)
  \/ LoadBegin \/ LoadRefuse \/ LoadPublish \/ Reload \/ Capture \/ Restore
  \/ \E s \in {"a", "b"} : Clear(s)

TypeOK ==
  /\ \A i \in Ids : catalog[i].state \in {"ABSENT", "CREATING", "READY", "NEEDS_REPAIR"}
  /\ generation \in 1..MaxGeneration /\ loads \in 0..MaxLoads /\ request \in {"idle", "checking"}

(* A :load that is being judged or was refused leaves no entry behind. *)
NoPartialLoad == op \in {"loading", "refused"} => catalog = before.catalog
(* A number is never given out again, whatever was reset, restored or reloaded. *)
GenerationNeverReturns == generation >= top
FreshBuilds ==
  op \in {"create", "load", "repair", "reload"} =>
    \A i \in Ids : (catalog[i] # before.catalog[i] /\ catalog[i] # Absent) => catalog[i].generation > before.generation
(* Only :repair takes an index out of NEEDS_REPAIR, and it does not make it ready. *)
Lifecycle ==
  /\ op = "complete" => \A i \in Ids : catalog[i] # before.catalog[i] => before.catalog[i].state = "CREATING"
  /\ op = "repair" => \A i \in Ids : catalog[i] # before.catalog[i] => catalog[i].state = "CREATING"
ReloadKeepsApi == op = "reload" => \A i \in Ids : ~File(i) => catalog[i] = before.catalog[i]
(* A reset, a deletion or a restore of one session changes no index of the other. *)
OtherSessionUnchanged ==
  /\ \A s \in {"a", "b"} : op = Clearing(s) => \A i \in Ids : Owner(i) # s => catalog[i] = before.catalog[i]
  /\ op = "restore" => \A i \in Ids : Owner(i) # "a" => catalog[i] = before.catalog[i]
ClearLeavesFileOnly ==
  \A s \in {"a", "b"} : op = Clearing(s) =>
    \A i \in Ids : Owner(i) = s => IF File(i) THEN catalog[i].state = "READY" ELSE catalog[i] = Absent
RestoreGivesBack ==
  op = "restore" => \A i \in Ids : Owner(i) = "a" =>
    catalog[i] = (IF File(i) /\ saved.loads # loads THEN before.catalog[i] ELSE saved.entries[i])
====
