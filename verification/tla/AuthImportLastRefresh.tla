--------------------------- MODULE AuthImportLastRefresh ---------------------------
EXTENDS TLC

CONSTANT KeepRejected, ReplaceMetadata, ShareView

VARIABLES account, prior, candidate, phase, refused, lookup, listed
vars == <<account, prior, candidate, phase, refused, lookup, listed>>

Times == {"unset", "one", "two"}
Inputs == {"omitted", "null", "invalid", "one", "two"}
Accounts == [exists : BOOLEAN, refresh : Times]
Absent == [exists |-> FALSE, refresh |-> "unset"]
Decode(input) == IF input \in Times THEN input ELSE "unset"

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
  /\ lookup' = account
  /\ listed' = IF ShareView THEN account ELSE [account EXCEPT !.refresh = "unset"]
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
  /\ lookup \in Accounts
  /\ listed \in Accounts

RejectedRowKept ==
  (phase \in {"published", "checked"} /\ refused) => account = prior

AcceptedMetadata ==
  (phase \in {"published", "checked"} /\ ~refused) => account = candidate

ViewsAgree ==
  phase = "checked" => lookup = listed /\ lookup = account

=============================================================================
