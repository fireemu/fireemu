---------------------------- MODULE AuthEmailLinks ----------------------------
EXTENDS Naturals

(* A word names a lowercase address. Uppercase and lowercase representations can differ in byte length. *)
CONSTANTS NormalizeLink, NormalizeInput, NormalizeProvider
Words == {"dotted-i", "plain-i", "kelvin"}
Spellings == Words \X BOOLEAN
Empty == <<"", FALSE>>
Lower(s) == <<s[1], FALSE>>
Convert(s, enabled) == IF enabled THEN Lower(s) ELSE s

VARIABLES accounts, providers, link, intended, matched, expected
Init ==
    /\ accounts = [w \in Words |-> Empty]
    /\ providers = [w \in Words |-> Empty]
    /\ link = Empty
    /\ intended = ""
    /\ matched = FALSE
    /\ expected = FALSE

Register(s, federated) ==
    LET address == IF federated THEN Convert(s, NormalizeProvider) ELSE Lower(s)
    IN
    /\ accounts[s[1]] = Empty
    /\ accounts' = [accounts EXCEPT ![s[1]] = address]
    /\ providers' = IF federated THEN [providers EXCEPT ![s[1]] = address] ELSE providers
    /\ UNCHANGED <<link, intended, matched, expected>>

Send(s) ==
    /\ link = Empty
    /\ link' = Convert(s, NormalizeLink)
    /\ intended' = s[1]
    /\ UNCHANGED <<accounts, providers, matched, expected>>

(* Preserve the link after a spelling mismatch. A matching spelling must also agree with the live account. *)
Redeem(s) ==
    LET input == Convert(s, NormalizeInput)
        current == accounts[s[1]]
        ok == link = input /\ (current = Empty \/ current = input)
        reference == intended = s[1]
    IN
    /\ matched' = ok
    /\ expected' = reference
    /\ link' = IF ok THEN Empty ELSE link
    /\ intended' = IF reference THEN "" ELSE intended
    /\ accounts' = IF ok THEN [accounts EXCEPT ![s[1]] = input] ELSE accounts
    /\ UNCHANGED providers

Next ==
    \E s \in Spellings :
        \/ \E federated \in BOOLEAN : Register(s, federated)
        \/ Send(s)
        \/ Redeem(s)

StoredLink == link = <<intended, FALSE>>
StoredProvider == \A w \in Words : providers[w] = Empty \/ providers[w] = <<w, FALSE>>
Match == matched = expected
StoredAccount == \A w \in Words : accounts[w] = Empty \/ accounts[w] = <<w, FALSE>>
===============================================================================
