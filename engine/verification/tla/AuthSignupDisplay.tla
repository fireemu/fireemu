---- MODULE AuthSignupDisplay ----

(* End-user sign-up admission. Each run chooses one request for an absent
   account or an existing anonymous account. The model abstracts the HTTP
   parser, Unicode classification, token verification and account indexing. *)

CONSTANT CheckDisplay

VARIABLES credentials, display, localId, phase, account, name, response
vars == <<credentials, display, localId, phase, account, name, response>>

MissingCredential == {"missingEmail", "missingPassword"}
CredentialPaths == {"anonymous", "password", "upgrade"} \cup MissingCredential
DisplayKinds == {"text", "control", "nonString", "omitted"}
InitialAccount == IF credentials = "upgrade" THEN "anonymous" ELSE "absent"
InitialName == IF credentials = "upgrade" THEN "original" ELSE "absent"

Init ==
  /\ credentials \in CredentialPaths
  /\ display \in DisplayKinds
  /\ localId \in BOOLEAN
  /\ phase = "validate"
  /\ account = InitialAccount
  /\ name = InitialName
  /\ response = "pending"

Validate ==
  /\ phase = "validate"
  /\ response' = IF localId THEN "unexpectedLocalId"
                 ELSE IF CheckDisplay /\ display = "control" THEN "invalidDisplay"
                 ELSE IF credentials \in MissingCredential THEN credentials
                 ELSE "pending"
  /\ phase' = IF response' = "pending" THEN "commit" ELSE "done"
  /\ UNCHANGED <<credentials, display, localId, account, name>>

Commit ==
  /\ phase = "commit"
  /\ phase' = "done"
  /\ account' = IF credentials = "upgrade" THEN "upgraded" ELSE "created"
  /\ name' = IF display = "text" THEN "display" ELSE name
  /\ response' = "accepted"
  /\ UNCHANGED <<credentials, display, localId>>

Done == phase = "done" /\ UNCHANGED vars

Spec == Init /\ [][Validate \/ Commit \/ Done]_vars

LocalIdWins ==
  (phase = "done" /\ localId) => response = "unexpectedLocalId"

DisplayWins ==
  (phase = "done" /\ ~localId /\ display = "control") => response = "invalidDisplay"

MissingCredentialWins ==
  (phase = "done" /\ ~localId /\ display # "control" /\ credentials \in MissingCredential)
  => response = credentials

RefusalPreservesAccount ==
  response # "accepted" => account = InitialAccount /\ name = InitialName

AcceptedAccount ==
  (phase = "done" /\ ~localId /\ display # "control" /\ credentials \notin MissingCredential)
  => /\ response = "accepted"
     /\ account = IF credentials = "upgrade" THEN "upgraded" ELSE "created"
     /\ name = IF display = "text" THEN "display" ELSE InitialName

====
