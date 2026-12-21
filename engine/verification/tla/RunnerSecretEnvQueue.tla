------------------------ MODULE RunnerSecretEnvQueue ------------------------
EXTENDS Naturals, FiniteSets

(* The Node worker shares one `process.env` between all invocations. `withScopedExecution`
 * (`tools/runner-node/femu_runner.mjs`) admits invocations through one queue:
 *   - "bound" invocations (their function declares a local secret) run alone with their secrets set;
 *   - "shared" invocations (no local secret) may overlap each other with every local secret hidden;
 *   - a bound invocation waits for the previous bound one and for every shared one admitted before it;
 *   - a shared invocation waits for the last bound one queued before it.
 * `Queue = FALSE` models the defect found in review: shared invocations bypass the queue. *)

CONSTANTS Invocations, Bound, Queue
ASSUME Bound \subseteq Invocations

VARIABLES state,        \* "new" | "waiting" | "running" | "done"
          deps,         \* invocations that must be done before this one starts
          lastBound,    \* the queue tail: last bound invocation admitted (or {})
          pendingShared \* shared invocations admitted since the last bound one

vars == <<state, deps, lastBound, pendingShared>>

TypeOK ==
  /\ state \in [Invocations -> {"new", "waiting", "running", "done"}]
  /\ deps \in [Invocations -> SUBSET Invocations]
  /\ lastBound \in SUBSET Invocations
  /\ pendingShared \in SUBSET Invocations

Init ==
  /\ state = [i \in Invocations |-> "new"]
  /\ deps = [i \in Invocations |-> {}]
  /\ lastBound = {}
  /\ pendingShared = {}

Arrive(i) ==
  /\ state[i] = "new"
  /\ state' = [state EXCEPT ![i] = "waiting"]
  /\ IF i \in Bound
       THEN /\ deps' = [deps EXCEPT ![i] = lastBound \cup pendingShared]
            /\ lastBound' = {i}
            /\ pendingShared' = {}
       ELSE /\ deps' = [deps EXCEPT ![i] = IF Queue THEN lastBound ELSE {}]
            /\ pendingShared' = IF Queue THEN pendingShared \cup {i} ELSE pendingShared
            /\ UNCHANGED lastBound

Start(i) ==
  /\ state[i] = "waiting"
  /\ \A d \in deps[i] : state[d] = "done"
  /\ state' = [state EXCEPT ![i] = "running"]
  /\ UNCHANGED <<deps, lastBound, pendingShared>>

Finish(i) ==
  /\ state[i] = "running"
  /\ state' = [state EXCEPT ![i] = "done"]
  /\ UNCHANGED <<deps, lastBound, pendingShared>>

AllDone == (\A i \in Invocations : state[i] = "done") /\ UNCHANGED vars

Next == (\E i \in Invocations : Arrive(i) \/ Start(i) \/ Finish(i)) \/ AllDone

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Running == {i \in Invocations : state[i] = "running"}

\* While a secret is in `process.env` (a bound invocation is running), nothing else runs.
SecretsNeverVisibleToOthers ==
  \A b \in Running \cap Bound : Running = {b}

\* The queue never deadlocks: every admitted invocation eventually finishes.
EveryInvocationFinishes ==
  \A i \in Invocations : (state[i] = "waiting") ~> (state[i] = "done")
=============================================================================
