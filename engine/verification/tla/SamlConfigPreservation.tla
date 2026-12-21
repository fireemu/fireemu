------------------------- MODULE SamlConfigPreservation -------------------------
EXTENDS Naturals

CONSTANT RewindProvider
VARIABLES stores, last

Scopes == {"daemon", "named"}
NoCapture == 0
Captured(a) == IF a THEN 2 ELSE 1
ProviderValues == {"absent", "initial", "changed"}
Observations == [kind : {"none", "capture", "restore", "wipe", "reset", "failed"},
                 scope : Scopes, provider : ProviderValues, sequence : 0..2,
                 account : BOOLEAN, captured : 0..2]
Empty == [provider |-> "absent", sequence |-> 0, account |-> FALSE, captured |-> NoCapture]

Init ==
  /\ stores = [s \in Scopes |-> Empty]
  /\ last = [kind |-> "none", scope |-> "daemon", provider |-> "absent", sequence |-> 0,
             account |-> FALSE, captured |-> NoCapture]

Observe(kind, s) ==
  [kind |-> kind, scope |-> s, provider |-> stores[s].provider,
   sequence |-> stores[s].sequence, account |-> stores[s].account, captured |-> stores[s].captured]

Write(s, p, a) ==
  /\ stores' = [stores EXCEPT ![s].provider = p,
                ![s].sequence = IF p # "absent" /\ @ < 2 THEN @ + 1 ELSE @,
                ![s].account = a]
  /\ last' = Observe("none", s)

Capture(s) ==
  /\ stores' = [stores EXCEPT ![s].captured = Captured(stores[s].account)]
  /\ last' = Observe("capture", s)

Replace(s, kind, ok) ==
  /\ kind = "restore" => stores[s].captured # NoCapture
  /\ stores' = IF ~ok THEN stores ELSE
       [stores EXCEPT ![s].provider = IF RewindProvider /\ kind = "restore" THEN "absent" ELSE @,
                      ![s].account = kind = "restore" /\ stores[s].captured = 2,
                      ![s].captured = IF kind = "reset" /\ s = "daemon" THEN NoCapture ELSE @]
  /\ last' = Observe(IF ok THEN kind ELSE "failed", s)

Next == \E s \in Scopes:
  \/ \E p \in ProviderValues, a \in BOOLEAN: Write(s, p, a)
  \/ Capture(s)
  \/ \E kind \in {"restore", "wipe", "reset"}, ok \in BOOLEAN: Replace(s, kind, ok)

Typed ==
  /\ last \in Observations
  /\ stores \in [Scopes -> [provider : ProviderValues, sequence : 0..2,
                              account : BOOLEAN, captured : 0..2]]

LiveProviderPreserved ==
  last.kind # "none" => /\ stores[last.scope].provider = last.provider
                       /\ stores[last.scope].sequence = last.sequence

AccountsFollowOperation ==
  CASE last.kind = "capture" -> stores[last.scope].captured = Captured(last.account)
    [] last.kind = "restore" -> stores[last.scope].account = (last.captured = 2)
    [] last.kind \in {"wipe", "reset"} -> ~stores[last.scope].account
    [] last.kind = "failed" -> /\ stores[last.scope].account = last.account
                              /\ stores[last.scope].captured = last.captured
    [] OTHER -> TRUE

=============================================================================
