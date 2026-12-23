------------------------- MODULE WorldCloneLifecycle -------------------------
(* The life of test worlds inside one daemon (native/io/femu_world_clone.c, decisions in femu_world_clone_rules.h).

   One reactor thread serves the root server and every world. A world's row goes Building -> Live -> Draining -> Dead,
   or Building -> Dead when a step of the copy fails. The stores are copy-on-write trees whose nodes carry a reference
   count without atomics; one node per tree stands for its root here. A root request may wait inside a nested pump,
   which gives the worlds their turns, and a deletion can arrive at any of these moments.

   Checked: a world is reachable only once its rules are compiled and its listeners are bound; its memory stays while a
   frame of the reactor still holds its row; a handle never names a later world in the same row; no write is seen by
   another server; the counts match the holders, so nothing leaks and nothing is freed twice; every deleted world is
   freed in the end. Each switch below turns one protection off, and its .cfg must then violate the named invariant. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Rows,             (* the rows of the world set *)
          MaxGeneration,    (* worlds made in one behavior *)
          EarlyFree,        (* free a draining world at once instead of between outermost turns *)
          NoGeneration,     (* resolve a handle by its row alone *)
          PublishEarly,     (* go live before rules and listeners are ready *)
          WriteShared,      (* write a node in place although another tree holds it *)
          LeakOnFailure     (* forget the retained root when a copy fails *)

Generations == 1..MaxGeneration
NoGen == 0
Root == 0                              (* the writer "root server"; a world writes as its generation *)
Nodes == 1..(Cardinality(Rows) + 2)    (* one per tree and a spare for the copy a write makes *)
NoNode == 0
States == {"Dead", "Building", "Live", "Draining"}

VARIABLES state, gen, rules, bound, node, (* the rows *)
          rootNode, refs, data,           (* the root's tree, and each node's count and content *)
          expected, rootExpected,         (* ghosts: what each server alone has written, over what it was cloned from *)
          lastGen,
          phase,                          (* "idle" between outermost turns, else "turn" *)
          pumping,                        (* a root request waits inside a nested pump *)
          stack,                          (* rows whose own turn is running *)
          pinned                          (* rows a frame of the running outermost turn has looked up *)

rowVars == <<state, gen, rules, bound, node, expected>>
treeVars == <<rootNode, refs, data, rootExpected>>
loopVars == <<phase, pumping, stack, pinned>>
vars == <<rowVars, treeVars, lastGen, loopVars>>

Init ==
  /\ state = [r \in Rows |-> "Dead"]
  /\ gen = [r \in Rows |-> NoGen]
  /\ rules = [r \in Rows |-> FALSE]
  /\ bound = [r \in Rows |-> FALSE]
  /\ node = [r \in Rows |-> NoNode]
  /\ expected = [r \in Rows |-> {}]
  /\ rootNode = 1
  /\ refs = [n \in Nodes |-> IF n = 1 THEN 1 ELSE 0]
  /\ data = [n \in Nodes |-> {}]
  /\ rootExpected = {}
  /\ lastGen = 0
  /\ phase = "idle"
  /\ pumping = FALSE
  /\ stack = {}
  /\ pinned = {}

(* --- The reactor --- *)

BeginTurn ==
  /\ phase = "idle"
  /\ \A r \in Rows : state[r] # "Draining"                   (* femu_worlds_reap ends the turn before this one *)
  /\ phase' = "turn"
  /\ UNCHANGED <<rowVars, treeVars, lastGen, pumping, stack, pinned>>

EnterPump ==
  /\ phase = "turn" /\ ~pumping /\ stack = {}
  /\ pumping' = TRUE
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, stack, pinned>>

LeavePump ==
  /\ pumping /\ stack = {}
  /\ pumping' = FALSE
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, stack, pinned>>

EnterWorld(r) ==
  /\ phase = "turn" /\ stack = {} /\ state[r] = "Live"      (* femu_world_may_run *)
  /\ stack' = {r}
  /\ pinned' = pinned \cup {r}
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, pumping>>

LeaveWorld(r) ==
  /\ r \in stack
  /\ stack' = stack \ {r}
  /\ UNCHANGED <<rowVars, treeVars, lastGen, phase, pumping, pinned>>

EndTurn ==
  /\ phase = "turn" /\ ~pumping /\ stack = {}
  /\ \A r \in Rows : state[r] # "Building"                   (* a creation is one request of one turn *)
  /\ phase' = "idle"
  /\ pinned' = {}
  /\ UNCHANGED <<rowVars, treeVars, lastGen, pumping, stack>>

(* --- A creation, in the root's outermost turn: control requests are deferred while the root pumps --- *)

Allocate(r) ==
  /\ phase = "turn" /\ ~pumping /\ stack = {}
  /\ state[r] = "Dead" /\ lastGen < MaxGeneration
  /\ \A q \in Rows : state[q] # "Building"
  /\ lastGen' = lastGen + 1
  /\ state' = [state EXCEPT ![r] = "Building"]
  /\ gen' = [gen EXCEPT ![r] = lastGen']
  /\ node' = [node EXCEPT ![r] = rootNode]                    (* femu_btree_fork_view: one retain, no copy *)
  /\ refs' = [refs EXCEPT ![rootNode] = @ + 1]
  /\ expected' = [expected EXCEPT ![r] = rootExpected]
  /\ UNCHANGED <<rules, bound, rootNode, data, rootExpected, loopVars>>

CompileRules(r) ==
  /\ state[r] = "Building" /\ ~rules[r]
  /\ rules' = [rules EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<state, gen, bound, node, expected, treeVars, lastGen, loopVars>>

Bind(r) ==
  /\ state[r] = "Building" /\ ~bound[r]
  /\ bound' = [bound EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<state, gen, rules, node, expected, treeVars, lastGen, loopVars>>

Publish(r) ==
  /\ state[r] = "Building"
  /\ PublishEarly \/ (rules[r] /\ bound[r])                  (* femu_world_publish *)
  /\ state' = [state EXCEPT ![r] = "Live"]
  /\ UNCHANGED <<gen, rules, bound, node, expected, treeVars, lastGen, loopVars>>

Clear(r) ==
  /\ state' = [state EXCEPT ![r] = "Dead"]
  /\ gen' = [gen EXCEPT ![r] = NoGen]
  /\ rules' = [rules EXCEPT ![r] = FALSE]
  /\ bound' = [bound EXCEPT ![r] = FALSE]
  /\ node' = [node EXCEPT ![r] = NoNode]
  /\ expected' = [expected EXCEPT ![r] = {}]

FailBuild(r) ==
  /\ state[r] = "Building"
  /\ Clear(r)
  /\ refs' = IF LeakOnFailure THEN refs ELSE [refs EXCEPT ![node[r]] = @ - 1]
  /\ UNCHANGED <<rootNode, data, rootExpected, lastGen, loopVars>>

(* --- A deletion, or a fatal error of the world: at any moment of a turn, its own included --- *)

Delete(r) ==
  /\ phase = "turn" /\ state[r] = "Live"
  /\ state' = [state EXCEPT ![r] = "Draining"]
  /\ bound' = [bound EXCEPT ![r] = FALSE]
  /\ UNCHANGED <<gen, rules, node, expected, treeVars, lastGen, loopVars>>

Free(r) ==
  /\ state[r] = "Draining"
  /\ EarlyFree \/ (phase = "idle" /\ ~pumping /\ r \notin stack)   (* femu_world_may_free *)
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
  /\ phase = "turn" /\ stack = {}
  /\ Root \notin rootExpected
  /\ \A r \in Rows : state[r] # "Building"
  /\ \E t \in Nodes : WriteTo(rootNode, Root, t) /\ rootNode' = t
  /\ rootExpected' = rootExpected \cup {Root}
  /\ UNCHANGED <<rowVars, lastGen, loopVars>>

WorldWrite(r) ==
  /\ r \in stack /\ state[r] = "Live"
  /\ gen[r] \notin expected[r]
  /\ \E t \in Nodes : WriteTo(node[r], gen[r], t) /\ node' = [node EXCEPT ![r] = t]
  /\ expected' = [expected EXCEPT ![r] = @ \cup {gen[r]}]
  /\ UNCHANGED <<state, gen, rules, bound, rootNode, rootExpected, lastGen, loopVars>>

Next ==
  \/ BeginTurn \/ EnterPump \/ LeavePump \/ EndTurn \/ RootWrite
  \/ \E r \in Rows :
       \/ EnterWorld(r) \/ LeaveWorld(r) \/ Allocate(r) \/ CompileRules(r) \/ Bind(r) \/ Publish(r) \/ FailBuild(r)
       \/ Delete(r) \/ Free(r) \/ WorldWrite(r)

(* The reactor finishes what it began. A pump may be entered, and a sibling given its turn, any number of times before
   that, so ending them needs strong fairness. *)
Fairness ==
  /\ SF_vars(LeavePump) /\ SF_vars(EndTurn)
  /\ \A r \in Rows : WF_vars(LeaveWorld(r)) /\ WF_vars(Publish(r) \/ FailBuild(r)) /\ WF_vars(Free(r))

Spec == Init /\ [][Next]_vars /\ Fairness

(* --- Properties --- *)

TypeOK ==
  /\ state \in [Rows -> States]
  /\ gen \in [Rows -> 0..MaxGeneration]
  /\ node \in [Rows -> Nodes \cup {NoNode}]
  /\ rootNode \in Nodes
  /\ refs \in [Nodes -> 0..(Cardinality(Rows) + 1)]
  /\ phase \in {"idle", "turn"}
  /\ stack \subseteq Rows /\ pinned \subseteq Rows

PublishedIsReady == \A r \in Rows : state[r] = "Live" => rules[r] /\ bound[r]

MemoryHeldWhileReachable == \A r \in pinned \cup stack : state[r] # "Dead"

HandleNamesItsWorld == \A r \in Rows, g \in Generations : g <= lastGen /\ Finds(r, g) => gen[r] = g

Isolation ==
  /\ data[rootNode] = rootExpected
  /\ \A r \in Rows : node[r] # NoNode => data[node[r]] = expected[r]

Holders(n) == Cardinality({r \in Rows : node[r] = n}) + (IF rootNode = n THEN 1 ELSE 0)
CountsMatchHolders == \A n \in Nodes : refs[n] = Holders(n)

DrainingIsFreed == \A r \in Rows : (state[r] = "Draining") ~> (state[r] = "Dead")
=============================================================================
