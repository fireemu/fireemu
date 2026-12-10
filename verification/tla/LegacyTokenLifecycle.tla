------------------------- MODULE LegacyTokenLifecycle -------------------------
(* The legacy Identity Toolkit token of the strict profile: when it is issued and when it stops being honoured
   (reference jwt.rs `legacy_token_payload` 914, `verify_legacy_token` 956; store.rs `legacy_tokens_issued` 1809,
   `clear` 2223; C `auth_issue_legacy_token`, `auth_verify_legacy_token`, `auth_wipe_accounts`,
   `femu_services_reset_all`).

   One project store and one tenant store hold accounts under the same local IDs. A legacy token records the scope
   that issued it ("project" or "tenant"), the account's generation at that time (a local ID made again is another
   generation), the second it was issued in and the store's session epoch. The project's store honours a token when
     - it has issued a legacy token since it was last emptied (`legacy/issued`),
     - the token names no tenant,
     - (no session epoch: the project's store has none, reference store.rs 7009-7021, and `verify_legacy_token`
       977-982 compares one only when the store has it; a reset and a wipe empty the store and keep the key),
     - the account exists, is enabled, and its `validSince` is not after the token's `iat`.
   The tenant's store honours none.

   The emulator's clock is virtual: a reset or a wipe may be followed by an earlier time, so `validSince` alone does
   not order a token against an account made after it.

   NoStaleAcceptance: whatever the store honours was issued by the project, not before the account's `validSince`,
   and for the account as it is now (the same generation) - or for a local ID deleted and made again no later than
   the second the token was issued in (within that second, or after a reset or a wipe set the virtual clock back),
   which `validSince` (whole seconds) cannot tell apart. That case is the reference's too (no epoch tells the store's
   lives apart) and is not closed here: only an administrator or a trusted custom-token signer chooses a local ID.

   The constants switch one check off each, to show that the invariant needs it:
     CheckEpoch = TRUE        the earlier design (8e47e68), which wrote a session epoch into the token and refused
                              one of an earlier store; the reference does not, so the model's design is FALSE;
     CheckTenant = FALSE      a tenant's token is honoured for the project's account of the same local ID;
     CheckValidSince = FALSE  a token issued before a password change is honoured after it. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Uids, MaxTime, MaxEpoch, MaxGen, MaxTokens, CheckEpoch, CheckTenant, CheckValidSince

VARIABLES now,       \* the clock, in whole seconds
          epoch,     \* the project store's session epoch
          issued,    \* the project store has issued a legacy token since it was last emptied
          acct,      \* scope -> uid -> the account: [gen, live, enabled, created, validSince]
          nextGen,   \* the next account generation
          tokens,    \* every legacy token ever issued
          honoured   \* tokens the project's store honoured, with the account it then named

Scopes == {"project", "tenant"}
vars == <<now, epoch, issued, acct, nextGen, tokens, honoured>>

NoAccount == [gen |-> 0, live |-> FALSE, enabled |-> FALSE, created |-> 0, validSince |-> 0]

Init == /\ now = 0
        /\ epoch = 0
        /\ issued = FALSE
        /\ acct = [s \in Scopes |-> [u \in Uids |-> NoAccount]]
        /\ nextGen = 1
        /\ tokens = {}
        /\ honoured = {}

Tick == /\ now < MaxTime
        /\ now' = now + 1
        /\ UNCHANGED <<epoch, issued, acct, nextGen, tokens, honoured>>

Create(s, u) == /\ ~acct[s][u].live
                /\ nextGen <= MaxGen
                /\ acct' = [acct EXCEPT ![s][u] = [gen |-> nextGen, live |-> TRUE, enabled |-> TRUE, created |-> now,
                                                    validSince |-> now]]
                /\ nextGen' = nextGen + 1
                /\ UNCHANGED <<now, epoch, issued, tokens, honoured>>

Delete(s, u) == /\ acct[s][u].live
                /\ acct' = [acct EXCEPT ![s][u] = NoAccount]
                /\ UNCHANGED <<now, epoch, issued, nextGen, tokens, honoured>>

Disable(s, u) == /\ acct[s][u].live
                 /\ acct' = [acct EXCEPT ![s][u].enabled = ~acct[s][u].enabled]
                 /\ UNCHANGED <<now, epoch, issued, nextGen, tokens, honoured>>

\* A password change moves `validSince` to the current second (it never moves back).
ChangePassword(s, u) == /\ acct[s][u].live
                        /\ acct[s][u].validSince <= now
                        /\ acct' = [acct EXCEPT ![s][u].validSince = now]
                        /\ UNCHANGED <<now, epoch, issued, nextGen, tokens, honoured>>

\* A sign-in without returnSecureToken (project), or a tenant's password change without it (tenant).
\* (MaxTokens bounds the model, not the service.)
Issue(s, u) == /\ acct[s][u].live /\ acct[s][u].enabled
               /\ Cardinality(tokens) < MaxTokens
               /\ tokens' = tokens \cup {[scope |-> s, uid |-> u, gen |-> acct[s][u].gen, iat |-> now, epoch |-> epoch]}
               /\ issued' = IF s = "project" THEN TRUE ELSE issued
               /\ UNCHANGED <<now, epoch, acct, nextGen, honoured>>

\* The project's account wipe and a reset: the store is emptied and another epoch starts. (A reset empties the
\* tenant's store too; a wipe leaves it.) The virtual clock may be set back with it.
Empty(all) == /\ epoch < MaxEpoch
              /\ epoch' = epoch + 1
              /\ \E n \in 0..now : now' = n
              /\ issued' = FALSE
              /\ acct' = [s \in Scopes |-> IF s = "project" \/ all THEN [u \in Uids |-> NoAccount] ELSE acct[s]]
              /\ UNCHANGED <<nextGen, tokens, honoured>>

\* What `auth_verify_legacy_token` accepts in the project's store.
Accepts(t) == LET a == acct["project"][t.uid] IN
              /\ issued
              /\ (CheckTenant => t.scope = "project")
              /\ (CheckEpoch => t.epoch = epoch)
              /\ t.iat <= now
              /\ a.live /\ a.enabled
              /\ (CheckValidSince => a.validSince <= t.iat)

Honour(t) == /\ Accepts(t)
             /\ honoured' = honoured \cup {[tok |-> t, gen |-> acct["project"][t.uid].gen,
                                            created |-> acct["project"][t.uid].created,
                                            validSince |-> acct["project"][t.uid].validSince]}
             /\ UNCHANGED <<now, epoch, issued, acct, nextGen, tokens>>

Next == \/ Tick
        \/ \E s \in Scopes, u \in Uids : Create(s, u) \/ Delete(s, u) \/ Disable(s, u) \/ ChangePassword(s, u) \/ Issue(s, u)
        \/ Empty(TRUE) \/ Empty(FALSE)
        \/ \E t \in tokens : Honour(t)
        \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

TypeOK == /\ now \in 0..MaxTime
          /\ epoch \in 0..MaxEpoch
          /\ issued \in BOOLEAN
          /\ nextGen \in 1..(MaxGen + 1)
          /\ \A t \in tokens : t.scope \in Scopes /\ t.uid \in Uids /\ t.gen \in 1..MaxGen /\ t.iat \in 0..MaxTime

\* A tenant's token is never the project account's.
TenantTokensRefused == \A h \in honoured : h.tok.scope = "project"

\* A token issued before the account's current `validSince` is not honoured.
RevokedTokensRefused == \A h \in honoured : h.validSince <= h.tok.iat

\* A token of an earlier account under the local ID is not honoured, except for one made again no later than the
\* token's second.
EarlierAccountsRefused == \A h \in honoured : h.tok.scope = "project" => (h.tok.gen = h.gen \/ h.created <= h.tok.iat)

NoStaleAcceptance == TenantTokensRefused /\ RevokedTokensRefused /\ EarlierAccountsRefused
=============================================================================
