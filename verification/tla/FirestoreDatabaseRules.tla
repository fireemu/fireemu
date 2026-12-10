------------------------- MODULE FirestoreDatabaseRules -------------------------
(* Which Security Rules decide a client request to each Firestore database, while rules are loaded, replaced, fail to
   compile and are forgotten in any order (native/services/femu_services.c femu_services_firestore_ruleset,
   fs_load_database_rules, femu_services_forget_database_rules; reference adapter-grpc rules.rs rules_for_database,
   replace_database_source, forget_database_rules).
   - "(default)" is decided by the default rules.
   - "decl" is declared in firebase.json: it keeps its own slot (possibly without rules) for the whole run; deleting the
     database does not forget it.
   - "rt" is created at run time: it has rules only after a successful load, and deleting it forgets them.
   - "other" never gets rules.
   - A load that does not compile changes nothing.
   - A database without rules of its own: the strict profile refuses it, the emulator profile decides it by the default
     rules. A declared database without rules is judged as having none (strict refuses, emulator allows).
   The profile (Strict) is chosen at start and fixed for the run. Ghost variables (wantDflt, wantDecl, wantRt) record what the last
   successful load for each slot set, so the invariants can say that every decision follows the requested database's
   own rules and nothing else.
   Variants: fallback (strict falls back to the default rules, the old single-ruleset C behaviour), forget_all
   (forgetting also drops a declared database's rules), keep_on_fail (a failed compile still replaces). *)
EXTENDS Naturals

CONSTANTS FallbackToDefault, ForgetDeclared, FailedCompileReplaces

VARIABLES Strict, dflt, decl, rt, wantDflt, wantDecl, wantRt, last

vars == <<Strict, dflt, decl, rt, wantDflt, wantDecl, wantRt, last>>

Rules == {"none", "open", "closed"}
Loadable == {"open", "closed"}
Dbs == {"(default)", "decl", "rt", "other"}
Verdicts == {"allow", "deny"}

TypeOK ==
  /\ Strict \in BOOLEAN
  /\ dflt \in Rules /\ decl \in Rules /\ rt \in Rules
  /\ wantDflt \in Rules /\ wantDecl \in Rules /\ wantRt \in Rules
  /\ last \in [db : Dbs \cup {"-"}, verdict : Verdicts \cup {"-"}]

Init ==
  /\ Strict \in BOOLEAN
  /\ dflt \in Rules /\ decl \in Rules /\ rt = "none"
  /\ wantDflt = dflt /\ wantDecl = decl /\ wantRt = "none"
  /\ last = [db |-> "-", verdict |-> "-"]

(* The ruleset the selector picks for db: "none" means there is none. *)
Selected(db) ==
  IF db = "(default)" THEN dflt
  ELSE IF db = "decl" THEN decl
  ELSE IF db = "rt" /\ rt # "none" THEN rt
  ELSE IF Strict /\ ~FallbackToDefault THEN "none"
  ELSE dflt

Verdict(r) == IF r = "none" THEN (IF Strict THEN "deny" ELSE "allow") ELSE IF r = "open" THEN "allow" ELSE "deny"

(* Each change of the rules clears the recorded decision: the invariants judge a decision against the rules in force
   when it was made, i.e. in the state right after it. *)
NoDecision == [db |-> "-", verdict |-> "-"]

LoadDefault(r) == /\ dflt' = r /\ wantDflt' = r /\ last' = NoDecision /\ UNCHANGED <<Strict, decl, rt, wantDecl, wantRt>>
LoadDeclared(r) == /\ decl' = r /\ wantDecl' = r /\ last' = NoDecision /\ UNCHANGED <<Strict, dflt, rt, wantDflt, wantRt>>
LoadRuntime(r) == /\ rt' = r /\ wantRt' = r /\ last' = NoDecision /\ UNCHANGED <<Strict, dflt, decl, wantDflt, wantDecl>>

(* A source that does not compile: nothing changes, unless the variant replaces anyway. *)
FailRuntime ==
  IF FailedCompileReplaces THEN /\ rt' = "open" /\ UNCHANGED <<Strict, dflt, decl, wantDflt, wantDecl, wantRt, last>>
  ELSE UNCHANGED vars

(* Admin DeleteDatabase of "rt" or "decl". *)
Forget(db) ==
  /\ db \in {"rt", "decl"}
  /\ IF db = "rt" THEN /\ rt' = "none" /\ wantRt' = "none" /\ last' = NoDecision
                       /\ UNCHANGED <<Strict, dflt, decl, wantDflt, wantDecl>>
     ELSE IF ForgetDeclared THEN /\ decl' = "none" /\ UNCHANGED <<Strict, dflt, rt, wantDflt, wantDecl, wantRt, last>>
     ELSE UNCHANGED vars

Request(db) == /\ last' = [db |-> db, verdict |-> Verdict(Selected(db))]
               /\ UNCHANGED <<Strict, dflt, decl, rt, wantDflt, wantDecl, wantRt>>

Next ==
  \/ \E r \in Rules : LoadDefault(r)
  \/ \E r \in Rules : LoadDeclared(r)
  \/ \E r \in Loadable : LoadRuntime(r)
  \/ FailRuntime
  \/ \E db \in Dbs : Forget(db)
  \/ \E db \in Dbs : Request(db)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* The rules a database owns, per the last successful loads. *)
Own(db) == IF db = "(default)" THEN wantDflt ELSE IF db = "decl" THEN wantDecl ELSE IF db = "rt" THEN wantRt ELSE "none"

(* Under strict, every decision is the requested database's own rules' (none: refuse); no database is decided by
   another's rules. *)
StrictOwnRulesOnly == (Strict /\ last.db # "-") => last.verdict = Verdict(Own(last.db))

(* Under the emulator profile, a database that is neither (default) nor declared and has no rules of its own is decided
   by the default rules; every other one by its own. *)
EmulatorFallsBackToDefault ==
  (~Strict /\ last.db # "-") =>
    last.verdict = Verdict(IF last.db \notin {"(default)", "decl"} /\ Own(last.db) = "none" THEN wantDflt
                           ELSE Own(last.db))

(* What a slot holds is what its last successful load set: a failed compile or a forget of another slot never changes
   it, and forgetting never drops a declared database's rules. *)
SlotsHoldTheirLoads == dflt = wantDflt /\ decl = wantDecl /\ rt = wantRt
=============================================================================
