---- MODULE CelRulesLifecycle ----
EXTENDS Naturals, FiniteSets

CONSTANTS
  DocPaths,       \* e.g. {1, 2, 3}
  MaxExprBudget,  \* e.g. 3
  MaxRulesGen     \* e.g. 3

EvalStates == {"IDLE", "RUNNING", "ALLOWED", "DENIED"}

VARIABLES
  liveRulesGen,     \* 0..MaxRulesGen (0 = default deny-all / unloaded)
  evalState,        \* EvalStates
  evalPinnedGen,    \* 0..MaxRulesGen (pinned ruleset generation at StartEval)
  evalGhostGen,     \* Ghost copy of pinned generation to check immutability across hot-reload
  docReadLimit,     \* 1..2 (models single-op 10 vs multi-op 20 vs Storage cross-service 2)
  readCache,        \* SUBSET DocPaths (deduplicated per-path DocumentAccess cache)
  exprSteps,        \* 0..MaxExprBudget
  hardBudgetStop,   \* BOOLEAN: once TRUE, later `||` or `allow` clauses CANNOT override to ALLOWED!
  fsEpoch,          \* 0..3 (Firestore CoW store state token)
  authEpoch,        \* 0..3 (Auth CoW store state token)
  storageEpoch,     \* 0..3 (Storage CoW store state token)
  clockNow,         \* 0..3 (VirtualClock state token)
  snapValid,        \* BOOLEAN
  snapTuple,        \* <<fs, auth, storage, clock>> captured atomically at Checkpoint
  justRestored      \* BOOLEAN: TRUE immediately after RestoreAll until next service mutation/checkpoint

vars == <<liveRulesGen, evalState, evalPinnedGen, evalGhostGen, docReadLimit,
          readCache, exprSteps, hardBudgetStop,
          fsEpoch, authEpoch, storageEpoch, clockNow, snapValid, snapTuple, justRestored>>

TypeOK ==
  /\ liveRulesGen \in 0..MaxRulesGen
  /\ evalState \in EvalStates
  /\ evalPinnedGen \in 0..MaxRulesGen
  /\ evalGhostGen \in 0..MaxRulesGen
  /\ docReadLimit \in 1..2
  /\ readCache \subseteq DocPaths
  /\ exprSteps \in 0..MaxExprBudget
  /\ hardBudgetStop \in BOOLEAN
  /\ fsEpoch \in 0..2
  /\ authEpoch \in 0..2
  /\ storageEpoch \in 0..2
  /\ clockNow \in 0..2
  /\ snapValid \in BOOLEAN
  /\ snapTuple \in (0..2) \X (0..2) \X (0..2) \X (0..2)
  /\ justRestored \in BOOLEAN

\* Hot-reloading or deleting live rules never mutates an in-flight evaluation's pinned ruleset
ActiveRulesetImmutableForInflightEval ==
  (evalState # "IDLE") => (evalPinnedGen = evalGhostGen)

\* Deduplicated `get`/`exists` read cache never exceeds the request's configured read limit
DocReadBudgetRespected ==
  Cardinality(readCache) <= docReadLimit

\* Hard expression-budget exhaustion (`RULES-EXPRESSIONS-PER-REQUEST`) stops the request and can never allow
ExprBudgetStopsRequest ==
  hardBudgetStop => (evalState # "ALLOWED")

\* Unified CoW snapshot tuple stays within valid domain and RestoreAll restores all 4 components atomically
SnapshotsConsistentAcrossServices ==
  /\ (snapValid => (snapTuple \in (0..2) \X (0..2) \X (0..2) \X (0..2)))
  /\ (justRestored => (snapValid /\ <<fsEpoch, authEpoch, storageEpoch, clockNow>> = snapTuple))

Init ==
  /\ liveRulesGen = 0
  /\ evalState = "IDLE"
  /\ evalPinnedGen = 0
  /\ evalGhostGen = 0
  /\ docReadLimit = 1
  /\ readCache = {}
  /\ exprSteps = 0
  /\ hardBudgetStop = FALSE
  /\ fsEpoch = 0
  /\ authEpoch = 0
  /\ storageEpoch = 0
  /\ clockNow = 0
  /\ snapValid = FALSE
  /\ snapTuple = <<0, 0, 0, 0>>
  /\ justRestored = FALSE

HotReloadRules ==
  /\ liveRulesGen < MaxRulesGen
  /\ liveRulesGen' = liveRulesGen + 1
  /\ UNCHANGED <<evalState, evalPinnedGen, evalGhostGen, docReadLimit, readCache,
                 exprSteps, hardBudgetStop, fsEpoch, authEpoch, storageEpoch,
                 clockNow, snapValid, snapTuple, justRestored>>

ClearRulesToOpenDefault ==
  /\ liveRulesGen # 0
  /\ liveRulesGen' = 0
  /\ UNCHANGED <<evalState, evalPinnedGen, evalGhostGen, docReadLimit, readCache,
                 exprSteps, hardBudgetStop, fsEpoch, authEpoch, storageEpoch,
                 clockNow, snapValid, snapTuple, justRestored>>

\* Matches `check_firestore_rules_ex`: when `active_rules == NULL` (`liveRulesGen = 0`), emulator is open-by-default;
\* once a ruleset is loaded (`liveRulesGen > 0`), evaluation runs under that pinned generation.
StartEval(lim) ==
  /\ evalState = "IDLE"
  /\ lim \in 1..2
  /\ evalState' = IF liveRulesGen = 0 THEN "ALLOWED" ELSE "RUNNING"
  /\ evalPinnedGen' = liveRulesGen
  /\ evalGhostGen' = liveRulesGen
  /\ docReadLimit' = lim
  /\ readCache' = {}
  /\ exprSteps' = 0
  /\ hardBudgetStop' = FALSE
  /\ UNCHANGED <<liveRulesGen, fsEpoch, authEpoch, storageEpoch, clockNow, snapValid, snapTuple, justRestored>>

\* Charge one AST/bytecode expression step; hitting MaxExprBudget latches hardBudgetStop and denies
StepExpr ==
  /\ evalState = "RUNNING"
  /\ ~hardBudgetStop
  /\ IF exprSteps < MaxExprBudget
     THEN /\ exprSteps' = exprSteps + 1
          /\ UNCHANGED <<evalState, hardBudgetStop>>
     ELSE /\ hardBudgetStop' = TRUE
          /\ evalState' = "DENIED"
          /\ UNCHANGED exprSteps
  /\ UNCHANGED <<liveRulesGen, evalPinnedGen, evalGhostGen, docReadLimit, readCache,
                 fsEpoch, authEpoch, storageEpoch, clockNow, snapValid, snapTuple, justRestored>>

\* Cached `get(p)` / `exists(p)`: already-cached `p` is free; uncached `p` beyond `docReadLimit` raises soft/limit deny
AccessDoc(p) ==
  /\ evalState = "RUNNING"
  /\ ~hardBudgetStop
  /\ p \in DocPaths
  /\ IF p \in readCache
     THEN UNCHANGED <<readCache, evalState>>
     ELSE IF Cardinality(readCache) < docReadLimit
          THEN /\ readCache' = readCache \cup {p}
               /\ UNCHANGED evalState
          ELSE /\ evalState' = "DENIED"
               /\ UNCHANGED readCache
  /\ UNCHANGED <<liveRulesGen, evalPinnedGen, evalGhostGen, docReadLimit, exprSteps,
                 hardBudgetStop, fsEpoch, authEpoch, storageEpoch, clockNow, snapValid, snapTuple, justRestored>>

\* Soft error in an earlier `||` operand or earlier `allow` clause can still allow ONLY if ~hardBudgetStop!
AllowAfterOrAbsorption ==
  /\ evalState = "RUNNING"
  /\ ~hardBudgetStop
  /\ evalPinnedGen > 0
  /\ evalState' = "ALLOWED"
  /\ UNCHANGED <<liveRulesGen, evalPinnedGen, evalGhostGen, docReadLimit, readCache,
                 exprSteps, hardBudgetStop, fsEpoch, authEpoch, storageEpoch,
                 clockNow, snapValid, snapTuple, justRestored>>

DenyNoMatchingAllow ==
  /\ evalState = "RUNNING"
  /\ evalState' = "DENIED"
  /\ UNCHANGED <<liveRulesGen, evalPinnedGen, evalGhostGen, docReadLimit, readCache,
                 exprSteps, hardBudgetStop, fsEpoch, authEpoch, storageEpoch,
                 clockNow, snapValid, snapTuple, justRestored>>

FinishEval ==
  /\ evalState \in {"ALLOWED", "DENIED"}
  /\ evalState' = "IDLE"
  /\ evalPinnedGen' = 0
  /\ evalGhostGen' = 0
  /\ readCache' = {}
  /\ exprSteps' = 0
  /\ hardBudgetStop' = FALSE
  /\ UNCHANGED <<liveRulesGen, docReadLimit, fsEpoch, authEpoch, storageEpoch,
                 clockNow, snapValid, snapTuple, justRestored>>

MutateServices ==
  /\ evalState = "IDLE"
  /\ fsEpoch' = (fsEpoch + 1) % 3
  /\ authEpoch' = (authEpoch + 1) % 3
  /\ storageEpoch' = (storageEpoch + 1) % 3
  /\ clockNow' = (clockNow + 1) % 3
  /\ justRestored' = FALSE
  /\ UNCHANGED <<liveRulesGen, evalState, evalPinnedGen, evalGhostGen, docReadLimit,
                 readCache, exprSteps, hardBudgetStop, snapValid, snapTuple>>

CheckpointAll ==
  /\ evalState = "IDLE"
  /\ snapValid' = TRUE
  /\ snapTuple' = <<fsEpoch, authEpoch, storageEpoch, clockNow>>
  /\ justRestored' = FALSE
  /\ UNCHANGED <<liveRulesGen, evalState, evalPinnedGen, evalGhostGen, docReadLimit,
                 readCache, exprSteps, hardBudgetStop, fsEpoch, authEpoch, storageEpoch, clockNow>>

RestoreAll ==
  /\ evalState = "IDLE"
  /\ snapValid = TRUE
  /\ fsEpoch' = snapTuple[1]
  /\ authEpoch' = snapTuple[2]
  /\ storageEpoch' = snapTuple[3]
  /\ clockNow' = snapTuple[4]
  /\ justRestored' = TRUE
  /\ UNCHANGED <<liveRulesGen, evalState, evalPinnedGen, evalGhostGen, docReadLimit,
                 readCache, exprSteps, hardBudgetStop, snapValid, snapTuple>>

Next ==
  \/ HotReloadRules
  \/ ClearRulesToOpenDefault
  \/ \E lim \in 1..2 : StartEval(lim)
  \/ StepExpr
  \/ \E p \in DocPaths : AccessDoc(p)
  \/ AllowAfterOrAbsorption
  \/ DenyNoMatchingAllow
  \/ FinishEval
  \/ MutateServices
  \/ CheckpointAll
  \/ RestoreAll

Spec == Init /\ [][Next]_vars

====
