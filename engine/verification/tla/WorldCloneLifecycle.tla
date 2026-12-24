------------------------- MODULE WorldCloneLifecycle -------------------------
(* The life of test worlds inside one daemon (native/io/femu_world_clone.c, decisions in femu_world_clone_rules.h).

   One reactor thread serves the root server and every world. A world's row goes Building -> Live -> Draining -> Dead,
   or Building -> Dead when a step of the copy fails. The stores are copy-on-write trees whose nodes carry a reference
   count without atomics; one node per tree stands for its root here. A root request may wait inside a nested pump,
   which gives the worlds their turns, and a deletion can arrive at any of these moments.

   A world may run Functions: a worker process of its own, started as the last step of the copy. While a world waits for
   its worker, for the hello or for a blocking function, it yields: the root goes on in the state it entered the world
   with, and gives the siblings their turns. The clock and the Security Rules are settings, copied with the world.

   Checked: a world is reachable only once its rules are compiled and its listeners are bound; its memory stays while a
   frame of the reactor still holds its row; a handle never names a later world in the same row; no write is seen by
   another server, whether a client or a worker makes it, and neither is a change of a setting; the counts match the
   holders, so nothing leaks and nothing is freed twice; a worker lives as long as its world and no longer; whoever runs
   finds its own file-wide state; every deleted world is freed in the end. Each switch below turns one protection off,
   and its .cfg must then violate the named invariant. *)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS Rows,             (* the rows of the world set *)
          MaxGeneration,    (* worlds made in one behavior *)
          EarlyFree,        (* free a draining world at once instead of between outermost turns *)
          NoGeneration,     (* resolve a handle by its row alone *)
          PublishEarly,     (* go live before rules and listeners are ready *)
          WriteShared,      (* write a node in place although another tree holds it *)
          LeakOnFailure,    (* forget the retained root when a copy fails *)
          Functions,        (* a world may be made with Functions of its own, and worlds may wait *)
          Settings,         (* the settings that change: "clock", "rules" *)
          DataWrites,       (* clients write; off where only the settings matter *)
          SharedSettings,   (* the settings a world reads and changes in the root's copy *)
          PublishUnstarted, (* go live before the worker has said hello *)
          ParentEndpoints,  (* tell the worker of a world the root's ports *)
          OrphanWorker,     (* free a world without ending its worker *)
          KeepContext       (* yield to the root in the state of the world that waits *)

Generations == 1..MaxGeneration
NoGen == 0
Root == 0                              (* the writer "root server"; a world writes as its generation *)
Nodes == 1..(Cardinality(Rows) + 2)    (* one per tree and a spare for the copy a write makes *)
NoNode == 0
States == {"Dead", "Building", "Live", "Draining"}

VARIABLES state, gen, rules, bound, node, (* the rows *)
          worker,                         (* "none", "wanted", "starting", "ready", "failed", "abandoned" *)
          procs,                          (* the worlds whose worker process exists *)
          setting, rootSetting,           (* who has changed each setting of each server, those of the origin included *)
          settingExpected, rootSettingExpected,
          rootNode, refs, data,           (* the root's tree, and each node's count and content *)
          expected, rootExpected,         (* ghosts: what each server alone has written, over what it was cloned from *)
          lastGen,
          phase,                          (* "idle" between outermost turns, else "turn" *)
          pumping,                        (* a root request waits inside a nested pump *)
          stack,                          (* rows whose own turn is running, the innermost last *)
          yielding,                       (* the innermost of them waits, and the root goes on *)
          context,                        (* whose file-wide state is in place *)
          pinned                          (* rows a frame of the running outermost turn has looked up *)

workVars == <<worker, procs>>
settingVars == <<setting, rootSetting, settingExpected, rootSettingExpected>>
rowVars == <<state, gen, rules, bound, node, expected, workVars, settingVars>>
treeVars == <<rootNode, refs, data, rootExpected>>
loopVars == <<phase, pumping, stack, yielding, context, pinned>>
vars == <<rowVars, treeVars, lastGen, loopVars>>

OnStack(r) == \E i \in 1..Len(stack) : stack[i] = r
Top == stack[Len(stack)]
RootRuns == stack = <<>> \/ yielding
Runs(r) == ~RootRuns /\ Top = r

Init ==
  /\ state = [r \in Rows |-> "Dead"]
  /\ gen = [r \in Rows |-> NoGen]
  /\ rules = [r \in Rows |-> FALSE]
  /\ bound = [r \in Rows |-> FALSE]
  /\ node = [r \in Rows |-> NoNode]
  /\ expected = [r \in Rows |-> {}]
  /\ worker = [r \in Rows |-> "none"]
  /\ procs = {}
  /\ setting = [r \in Rows |-> [a \in Settings |-> {}]]
  /\ rootSetting = [a \in Settings |-> {}]
  /\ settingExpected = [r \in Rows |-> [a \in Settings |-> {}]]
  /\ rootSettingExpected = [a \in Settings |-> {}]
  /\ rootNode = 1
  /\ refs = [n \in Nodes |-> IF n = 1 THEN 1 ELSE 0]
  /\ data = [n \in Nodes |-> {}]
  /\ rootExpected = {}
  /\ lastGen = 0
  /\ phase = "idle"
  /\ pumping = FALSE
  /\ stack = <<>>
  /\ yielding = FALSE
  /\ context = Root
  /\ pinned = {}

(* --- The reactor --- *)

BeginTurn ==
  /\ phase = "idle"
  /\ \A r \in Rows : state[r] # "Draining"                   (* femu_worlds_reap ends the turn before this one *)
  /\ phase' = "turn"
  /\ UNCHANGED <<rowVars, treeVars, lastGen, pumping, stack, yielding, context, pinned>>

EnterPump ==
  /\ phase = "turn" /\ ~pumping /\ stack = <<>>
  /\ pumping' = TRUE
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, stack, yielding, context, pinned>>

LeavePump ==
  /\ pumping /\ stack = <<>>
  /\ pumping' = FALSE
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, stack, yielding, context, pinned>>

Push(r) ==                                                   (* world_enter *)
  /\ stack' = Append(stack, r)
  /\ yielding' = FALSE
  /\ context' = gen[r]

Pop ==                                                       (* world_leave: back to the root, which that world let run *)
  /\ stack' = SubSeq(stack, 1, Len(stack) - 1)
  /\ yielding' = (Len(stack) > 1)
  /\ context' = Root

EnterWorld(r) ==
  /\ phase = "turn" /\ RootRuns /\ state[r] = "Live" /\ ~OnStack(r)      (* femu_world_may_run *)
  /\ \A q \in Rows : state[q] = "Building" => OnStack(q)   (* a copy only runs siblings inside its worker wait *)
  /\ Push(r)
  /\ pinned' = pinned \cup {r}
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, pumping>>

LeaveWorld(r) ==
  /\ Runs(r) /\ worker[r] # "starting"
  /\ Pop
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, pumping, pinned>>

(* femu_worlds_yield: the world waits for its worker, and the root goes on in the state it had before. *)
Yield(r) ==
  /\ Runs(r) /\ state[r] # "Draining" /\ worker[r] \in {"starting", "ready"}
  /\ yielding' = TRUE
  /\ context' = IF KeepContext THEN context ELSE Root
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, pumping, stack, pinned>>

EndYield(r) ==
  /\ yielding /\ Top = r
  /\ yielding' = FALSE
  /\ context' = gen[r]
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, pumping, stack, pinned>>

EndTurn ==
  /\ phase = "turn" /\ ~pumping /\ stack = <<>>
  /\ \A r \in Rows : state[r] # "Building"                   (* a creation is one request of one turn *)
  /\ phase' = "idle"
  /\ pinned' = {}
  /\ UNCHANGED <<rowVars, treeVars, lastGen, pumping, stack, yielding, context>>

(* --- A creation, in the root's outermost turn: control requests are deferred while the root pumps --- *)

Allocate(r) ==
  /\ phase = "turn" /\ ~pumping /\ stack = <<>>
  /\ state[r] = "Dead" /\ lastGen < MaxGeneration
  /\ \A q \in Rows : state[q] # "Building"
  /\ lastGen' = lastGen + 1
  /\ state' = [state EXCEPT ![r] = "Building"]
  /\ gen' = [gen EXCEPT ![r] = lastGen']
  /\ node' = [node EXCEPT ![r] = rootNode]                    (* femu_btree_fork_view: one retain, no copy *)
  /\ refs' = [refs EXCEPT ![rootNode] = @ + 1]
  /\ expected' = [expected EXCEPT ![r] = rootExpected]
  /\ \E w \in (IF Functions THEN {"none", "wanted"} ELSE {"none"}) : worker' = [worker EXCEPT ![r] = w]
  /\ setting' = [setting EXCEPT ![r] = rootSetting]
  /\ settingExpected' = [settingExpected EXCEPT ![r] = rootSettingExpected]
  /\ UNCHANGED <<rules, bound, procs, rootSetting, rootSettingExpected, rootNode, data, rootExpected, loopVars>>

CompileRules(r) ==
  /\ state[r] = "Building" /\ ~rules[r]
  /\ rules' = [rules EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<state, gen, bound, node, expected, workVars, settingVars, treeVars, lastGen, loopVars>>

Bind(r) ==
  /\ state[r] = "Building" /\ ~bound[r]
  /\ bound' = [bound EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<state, gen, rules, node, expected, workVars, settingVars, treeVars, lastGen, loopVars>>

(* The last step of a copy with Functions, which waits as the world: start_functions. The row is not pinned, as frames
   further in look up live rows alone: once the start is over, only the creation itself knows the row and may free it. *)
StartWorker(r) ==
  /\ state[r] = "Building" /\ rules[r] /\ bound[r] /\ worker[r] = "wanted"
  /\ worker' = [worker EXCEPT ![r] = "starting"]
  /\ procs' = procs \cup {gen[r]}
  /\ Push(r)
  /\ UNCHANGED <<state, gen, rules, bound, node, expected, settingVars, treeVars, lastGen, phase, pumping, pinned>>

(* A worker can also say hello after the client left. Only the creator knows this row so it can clear it
   immediately (FailBuild), even though the worker is running. *)
EndStart(r) ==
  /\ Runs(r) /\ worker[r] = "starting"
  /\ \E w \in {"ready", "failed", "abandoned"} : worker' = [worker EXCEPT ![r] = w]
  /\ Pop
  /\ UNCHANGED <<state, gen, rules, bound, node, expected, procs, settingVars, treeVars, lastGen, phase, pumping, pinned>>

Publish(r) ==
  /\ state[r] = "Building" /\ stack = <<>>
  /\ PublishEarly \/ (rules[r] /\ bound[r])                  (* femu_world_publish *)
  /\ PublishUnstarted \/ worker[r] \in {"none", "ready"}
  /\ state' = [state EXCEPT ![r] = "Live"]
  /\ UNCHANGED <<gen, rules, bound, node, expected, workVars, settingVars, treeVars, lastGen, loopVars>>

Clear(r) ==
  /\ state' = [state EXCEPT ![r] = "Dead"]
  /\ gen' = [gen EXCEPT ![r] = NoGen]
  /\ rules' = [rules EXCEPT ![r] = FALSE]
  /\ bound' = [bound EXCEPT ![r] = FALSE]
  /\ node' = [node EXCEPT ![r] = NoNode]
  /\ expected' = [expected EXCEPT ![r] = {}]
  /\ worker' = [worker EXCEPT ![r] = "none"]
  /\ procs' = IF OrphanWorker THEN procs ELSE procs \ {gen[r]}
  /\ setting' = [setting EXCEPT ![r] = [a \in Settings |-> {}]]
  /\ settingExpected' = [settingExpected EXCEPT ![r] = [a \in Settings |-> {}]]
  /\ UNCHANGED <<rootSetting, rootSettingExpected>>

FailBuild(r) ==
  /\ state[r] = "Building" /\ stack = <<>>
  /\ Clear(r)
  /\ refs' = IF LeakOnFailure THEN refs ELSE [refs EXCEPT ![node[r]] = @ - 1]
  /\ UNCHANGED <<rootNode, data, rootExpected, lastGen, loopVars>>

(* --- A deletion, or a fatal error of the world: at any moment of a turn, its own included --- *)

Delete(r) ==
  /\ phase = "turn" /\ state[r] = "Live"
  /\ state' = [state EXCEPT ![r] = "Draining"]
  /\ bound' = [bound EXCEPT ![r] = FALSE]
  /\ UNCHANGED <<gen, rules, node, expected, workVars, settingVars, treeVars, lastGen, loopVars>>

Free(r) ==
  /\ state[r] = "Draining"
  /\ EarlyFree \/ (phase = "idle" /\ ~pumping /\ ~OnStack(r))   (* femu_world_may_free *)
  /\ Clear(r)
  /\ refs' = [refs EXCEPT ![node[r]] = @ - 1]
  /\ UNCHANGED <<rootNode, data, rootExpected, lastGen, loopVars>>

(* --- Handles: any generation ever given out may be asked for again, in the row it was given for --- *)

Finds(r, g) == state[r] = "Live" /\ (NoGeneration \/ gen[r] = g)   (* femu_world_handle_live *)

(* --- Writes --- *)

(* The node a write of the holder of `n` ends in: `n` itself when no other tree holds it, else a fresh copy. *)
WriteTo(n, writer, target) ==
  IF refs[n] = 1 \/ WriteShared
    THEN /\ target = n
         /\ refs' = refs
         /\ data' = [data EXCEPT ![n] = @ \cup {writer}]
    ELSE /\ refs[target] = 0
         /\ refs' = [refs EXCEPT ![n] = @ - 1, ![target] = 1]
         /\ data' = [data EXCEPT ![target] = data[n] \cup {writer}]

RootWrite ==
  /\ DataWrites /\ phase = "turn" /\ RootRuns
  /\ Root \notin rootExpected
  /\ \A r \in Rows : state[r] = "Building" => stack # <<>>    (* a copy lets nobody run before it waits *)
  /\ \E t \in Nodes : WriteTo(rootNode, Root, t) /\ rootNode' = t
  /\ rootExpected' = rootExpected \cup {Root}
  /\ UNCHANGED <<rowVars, lastGen, loopVars>>

(* A client's request, or one of the world's own worker: both arrive at the ports of the world. *)
WorldWrite(r) ==
  /\ DataWrites /\ Runs(r) /\ state[r] = "Live"
  /\ gen[r] \notin expected[r]
  /\ \E t \in Nodes : WriteTo(node[r], gen[r], t) /\ node' = [node EXCEPT ![r] = t]
  /\ expected' = [expected EXCEPT ![r] = @ \cup {gen[r]}]
  /\ UNCHANGED <<state, gen, rules, bound, workVars, settingVars, rootNode, rootExpected, lastGen, loopVars>>

(* A worker that was told the root's ports writes there what it should have written in its world. *)
StrayWrite(r) ==
  /\ ParentEndpoints /\ worker[r] = "ready" /\ state[r] = "Live" /\ phase = "turn" /\ RootRuns
  /\ gen[r] \notin data[rootNode]
  /\ \E t \in Nodes : WriteTo(rootNode, gen[r], t) /\ rootNode' = t
  /\ UNCHANGED <<rowVars, rootExpected, lastGen, loopVars>>

(* --- Settings: a server moves its clock or replaces its rules --- *)

ChangeRoot(a) ==
  /\ phase = "turn" /\ RootRuns /\ Root \notin rootSettingExpected[a]
  /\ \A r \in Rows : state[r] = "Building" => stack # <<>>
  /\ rootSetting' = [rootSetting EXCEPT ![a] = @ \cup {Root}]
  /\ rootSettingExpected' = [rootSettingExpected EXCEPT ![a] = @ \cup {Root}]
  /\ UNCHANGED <<state, gen, rules, bound, node, expected, workVars, setting, settingExpected, treeVars, lastGen, loopVars>>

ChangeWorld(r, a) ==
  /\ Runs(r) /\ state[r] = "Live" /\ gen[r] \notin settingExpected[r][a]
  /\ IF a \in SharedSettings
       THEN rootSetting' = [rootSetting EXCEPT ![a] = @ \cup {gen[r]}] /\ setting' = setting
       ELSE setting' = [setting EXCEPT ![r][a] = @ \cup {gen[r]}] /\ rootSetting' = rootSetting
  /\ settingExpected' = [settingExpected EXCEPT ![r][a] = @ \cup {gen[r]}]
  /\ UNCHANGED <<state, gen, rules, bound, node, expected, workVars, rootSettingExpected, treeVars, lastGen, loopVars>>

Next ==
  \/ BeginTurn \/ EnterPump \/ LeavePump \/ EndTurn \/ RootWrite
  \/ \E a \in Settings : ChangeRoot(a)
  \/ \E r \in Rows :
       \/ EnterWorld(r) \/ LeaveWorld(r) \/ Yield(r) \/ EndYield(r) \/ Allocate(r) \/ CompileRules(r) \/ Bind(r)
       \/ StartWorker(r) \/ EndStart(r) \/ Publish(r) \/ FailBuild(r) \/ Delete(r) \/ Free(r) \/ WorldWrite(r) \/ StrayWrite(r)
       \/ \E a \in Settings : ChangeWorld(r, a)

(* The reactor finishes what it began. A pump may be entered, and a sibling given its turn, any number of times before
   that, so ending them needs strong fairness. So does all that a world does in a turn where worlds may wait: each yield
   is one nested turn of the root, and each wait has its time limit. *)
WaitsEnd == \A r \in Rows : SF_vars(EndYield(r)) /\ SF_vars(LeaveWorld(r)) /\ SF_vars(EndStart(r))
Fairness ==
  /\ SF_vars(LeavePump) /\ SF_vars(EndTurn)
  /\ \A r \in Rows : WF_vars(LeaveWorld(r)) /\ WF_vars(Publish(r) \/ FailBuild(r)) /\ WF_vars(Free(r))
  /\ Functions => WaitsEnd

Spec == Init /\ [][Next]_vars /\ Fairness

(* --- Properties --- *)

TypeOK ==
  /\ state \in [Rows -> States]
  /\ gen \in [Rows -> 0..MaxGeneration]
  /\ node \in [Rows -> Nodes \cup {NoNode}]
  /\ rootNode \in Nodes
  /\ refs \in [Nodes -> 0..(Cardinality(Rows) + 1)]
  /\ phase \in {"idle", "turn"}
  /\ pinned \subseteq Rows
  /\ Len(stack) <= Cardinality(Rows) /\ \A i, j \in 1..Len(stack) : stack[i] \in Rows /\ (stack[i] = stack[j] => i = j)
  /\ yielding \in BOOLEAN /\ (yielding => stack # <<>>)
  /\ context \in 0..MaxGeneration
  /\ worker \in [Rows -> {"none", "wanted", "starting", "ready", "failed", "abandoned"}]
  /\ procs \subseteq Generations

PublishedIsReady == \A r \in Rows : state[r] = "Live" => rules[r] /\ bound[r] /\ worker[r] \in {"none", "ready"}

MemoryHeldWhileReachable == \A r \in Rows : r \in pinned \/ OnStack(r) => state[r] # "Dead"

HandleNamesItsWorld == \A r \in Rows, g \in Generations : g <= lastGen /\ Finds(r, g) => gen[r] = g

Isolation ==
  /\ data[rootNode] = rootExpected
  /\ \A r \in Rows : node[r] # NoNode => data[node[r]] = expected[r]

(* What a server goes by is what it was cloned with and has itself changed since. *)
SettingsIsolated ==
  /\ rootSetting = rootSettingExpected
  /\ \A r \in Rows, a \in Settings : state[r] # "Dead" =>
       (IF a \in SharedSettings THEN rootSetting ELSE setting[r])[a] = settingExpected[r][a]

(* A worker process belongs to a world that is still there, and a world that has one can end it. *)
WorkersBelongToWorlds == procs = {gen[r] : r \in {q \in Rows : worker[q] \in {"starting", "ready", "failed", "abandoned"}}}

ContextIsOwn == context = (IF RootRuns THEN Root ELSE gen[Top])

Holders(n) == Cardinality({r \in Rows : node[r] = n}) + (IF rootNode = n THEN 1 ELSE 0)
CountsMatchHolders == \A n \in Nodes : refs[n] = Holders(n)

AbandonedIsFreed == \A r \in Rows : (worker[r] = "abandoned") ~> (state[r] = "Dead")

DrainingIsFreed == \A r \in Rows : (state[r] = "Draining") ~> (state[r] = "Dead")
=============================================================================
