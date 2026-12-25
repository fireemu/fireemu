--------------------------- MODULE AuthImportLastRefresh ---------------------------
EXTENDS TLC

CONSTANT KeepRejected, ReplaceMetadata, ShareView, KeepOutsideDisplay

VARIABLES account, prior, candidate, phase, refused, lookup, listed
vars == <<account, prior, candidate, phase, refused, lookup, listed>>

OutsideDisplay == {"below", "above"}
Times == {"unset", "one", "two"} \cup OutsideDisplay
Inputs == {"omitted", "null", "invalid", "one", "two"} \cup OutsideDisplay
Accounts == [exists : BOOLEAN, refresh : Times]
PublicAccounts == [exists : BOOLEAN, refresh : Times \cup {"empty"}]
Absent == [exists |-> FALSE, refresh |-> "unset"]
Decode(input) == IF input \in Times THEN input ELSE "unset"
Display(record) ==
  IF record.refresh \in OutsideDisplay THEN [record EXCEPT !.refresh = "empty"] ELSE record
Render(record) ==
  IF ~KeepOutsideDisplay /\ record.refresh \in OutsideDisplay
  THEN [record EXCEPT !.refresh = "unset"]
  ELSE Display(record)

Init ==
  /\ account = Absent
  /\ prior = Absent
  /\ candidate = Absent
  /\ phase = "ready"
  /\ refused = FALSE
  /\ lookup = Absent
  /\ listed = Absent

Stage(profile, overwrite, input, failed) ==
  /\ phase # "staged"
  /\ prior' = account
  /\ candidate' = [exists |-> TRUE, refresh |-> Decode(input)]
  /\ refused' = (failed \/ (profile = "emulator" /\ account.exists /\ ~overwrite))
  /\ phase' = "staged"
  /\ UNCHANGED <<account, lookup, listed>>

Publish ==
  /\ phase = "staged"
  /\ account' = IF refused /\ KeepRejected THEN prior
                 ELSE IF ReplaceMetadata THEN candidate
                 ELSE [candidate EXCEPT !.refresh = prior.refresh]
  /\ phase' = "published"
  /\ UNCHANGED <<prior, candidate, refused, lookup, listed>>

Read ==
  /\ phase = "published"
  /\ lookup' = Render(account)
  /\ listed' = IF ShareView THEN Render(account) ELSE [account EXCEPT !.refresh = "unset"]
  /\ phase' = "checked"
  /\ UNCHANGED <<account, prior, candidate, refused>>

Next ==
  \/ \E profile \in {"strict", "emulator"}, overwrite \in BOOLEAN, input \in Inputs, failed \in BOOLEAN :
       Stage(profile, overwrite, input, failed)
  \/ Publish
  \/ Read

Spec == Init /\ [][Next]_vars

Types ==
  /\ account \in Accounts
  /\ prior \in Accounts
  /\ candidate \in Accounts
  /\ lookup \in PublicAccounts
  /\ listed \in PublicAccounts

RejectedRowKept ==
  (phase \in {"published", "checked"} /\ refused) => account = prior

AcceptedMetadata ==
  (phase \in {"published", "checked"} /\ ~refused) => account = candidate

ViewsAgree ==
  phase = "checked" => lookup = listed /\ lookup = Display(account)

OutsideValuePresent ==
  (phase = "checked" /\ account.refresh \in OutsideDisplay) =>
    lookup.refresh = "empty" /\ listed.refresh = "empty"

=============================================================================
