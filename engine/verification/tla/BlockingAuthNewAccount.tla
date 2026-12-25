---------------------- MODULE BlockingAuthNewAccount ----------------------
EXTENDS Naturals, FiniteSets

(* A sign-in that creates its account (password sign-up, federated, email-link, phone) runs beforeCreate and
 * then beforeSignIn with no lock held, and only afterwards commits against the live store. Identity
 * Platform creates the account before it runs beforeSignIn, so a refusal there (or a hook response that
 * disables the account) keeps the account and withholds only the session (`femu_auth.c`:
 * `auth_run_before_sign_in`, `auth_new_account_kept_without_session`). Two requests race for the same
 * identity (the same e-mail address, federated subject or phone number).
 * `KeepRefused = TRUE` is the implemented rule; `FALSE` is the earlier behaviour, where such a request
 * created nothing, kept so the invariant can be shown to catch it. *)

CONSTANTS Requests, KeepRefused

None == "none"
Outcomes == {"allow", "refuse", "disable"}

VARIABLES owner,        \* request whose account holds the identity, or None
          acctDisabled, \* that account is disabled
          pc,           \* per request, see TypeOK
          refused,      \* per request: beforeSignIn's function refused it
          disables      \* per request: a hook response disabled the new account

vars == <<owner, acctDisabled, pc, refused, disables>>

Final == {"session", "keptRefused", "keptDisabled", "createRefused", "conflict", "dropped"}

TypeOK ==
  /\ owner \in Requests \cup {None}
  /\ acctDisabled \in BOOLEAN
  /\ pc \in [Requests -> {"idle", "beforeCreate", "beforeSignIn", "commit"} \cup Final]
  /\ refused \in [Requests -> BOOLEAN]
  /\ disables \in [Requests -> BOOLEAN]

Init ==
  /\ owner = None
  /\ acctDisabled = FALSE
  /\ pc = [r \in Requests |-> "idle"]
  /\ refused = [r \in Requests |-> FALSE]
  /\ disables = [r \in Requests |-> FALSE]

\* The request finds the identity unused and prepares a new account.
Start(r) ==
  /\ pc[r] = "idle"
  /\ owner = None
  /\ pc' = [pc EXCEPT ![r] = "beforeCreate"]
  /\ UNCHANGED <<owner, acctDisabled, refused, disables>>

BeforeCreate(r, outcome) ==
  /\ pc[r] = "beforeCreate"
  /\ pc' = [pc EXCEPT ![r] = IF outcome = "refuse" THEN "createRefused" ELSE "beforeSignIn"]
  /\ disables' = [disables EXCEPT ![r] = (outcome = "disable")]
  /\ UNCHANGED <<owner, acctDisabled, refused>>

\* beforeSignIn runs even when beforeCreate's response disabled the account.
BeforeSignIn(r, outcome) ==
  /\ pc[r] = "beforeSignIn"
  /\ refused' = [refused EXCEPT ![r] = (outcome = "refuse")]
  /\ disables' = [disables EXCEPT ![r] = disables[r] \/ (outcome = "disable")]
  /\ pc' = [pc EXCEPT ![r] = IF outcome = "refuse" /\ ~KeepRefused THEN "dropped" ELSE "commit"]
  /\ UNCHANGED <<owner, acctDisabled>>

\* The live store is read again: an identity taken while the hooks ran ends the request with nothing created.
Commit(r) ==
  /\ pc[r] = "commit"
  /\ IF owner # None
       THEN /\ pc' = [pc EXCEPT ![r] = "conflict"]
            /\ UNCHANGED <<owner, acctDisabled>>
       ELSE /\ owner' = r
            /\ acctDisabled' = disables[r]
            /\ pc' = [pc EXCEPT ![r] = IF refused[r] THEN "keptRefused"
                                       ELSE IF disables[r] THEN "keptDisabled"
                                       ELSE "session"]
  /\ UNCHANGED <<refused, disables>>

\* Every request has ended; a request that never started (the identity was taken) stays idle.
Done == (\A r \in Requests : pc[r] \in Final \cup {"idle"}) /\ (owner # None \/ \A r \in Requests : pc[r] \in Final)
        /\ UNCHANGED vars

Next ==
  \/ \E r \in Requests : Start(r) \/ Commit(r)
  \/ \E r \in Requests, o \in Outcomes : BeforeCreate(r, o) \/ BeforeSignIn(r, o)
  \/ Done

Spec == Init /\ [][Next]_vars

\* A session is issued only for the account the request itself created, enabled and not refused.
SessionOnlyForOwnLiveAccount ==
  \A r \in Requests :
    pc[r] = "session" => (owner = r /\ ~acctDisabled /\ ~refused[r] /\ ~disables[r])

\* A request refused at beforeSignIn, or disabled by a response, has created its account (and a disabled one is stored disabled).
KeptAccountExists ==
  \A r \in Requests :
    /\ (pc[r] \in {"keptRefused", "keptDisabled"} => owner = r)
    /\ (pc[r] = "keptDisabled" => acctDisabled)
    /\ (pc[r] = "keptRefused" => acctDisabled = disables[r])

\* A refusing beforeCreate, and a request that lost the identity while its hooks ran, create nothing.
RefusedCreateAndConflictCreateNothing ==
  \A r \in Requests : pc[r] \in {"createRefused", "conflict"} => owner # r

\* At most one request ends up owning the identity.
OneAccountPerIdentity ==
  Cardinality({r \in Requests : pc[r] \in {"session", "keptRefused", "keptDisabled"}}) <= 1

\* The fixed defect: a refusal at beforeSignIn never drops the account its request was creating.
RefusalAtSignInNeverDropsAccount ==
  \A r \in Requests : pc[r] # "dropped"
=============================================================================
