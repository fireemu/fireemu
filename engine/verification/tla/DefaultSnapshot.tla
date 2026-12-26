---- MODULE DefaultSnapshot ----
EXTENDS Naturals
CONSTANTS FilterNamed, CountDatabase, PrepareTokens
VARIABLES owner, doc, saved, auth, tokens, retained
vars == <<owner, doc, saved, auth, tokens, retained>>
Init == /\ owner = TRUE /\ doc = TRUE /\ saved = "none"
        /\ auth = 0 /\ tokens = 0 /\ retained = "old"
Capture == /\ saved' = IF doc /\ ~(owner /\ FilterNamed) THEN "doc" ELSE "empty"
           /\ UNCHANGED <<owner, doc, auth, tokens, retained>>
Delete == /\ owner /\ owner' = FALSE /\ doc' = FALSE
          /\ UNCHANGED <<saved, auth, tokens, retained>>
Restore == /\ saved # "none"
           /\ doc' = IF owner THEN doc ELSE (saved = "doc")
           /\ auth' = 1 /\ tokens' = 1
           /\ UNCHANGED <<owner, saved, retained>>
FailTokens == /\ saved # "none"
              /\ auth' = IF PrepareTokens THEN auth ELSE 1
              /\ UNCHANGED <<owner, doc, saved, tokens, retained>>
\* The other retained data plus a replacement fits until its database is counted.
Replace == /\ retained' = IF 1 + 1 + (IF CountDatabase THEN 1 ELSE 0) > 2 THEN retained ELSE "new"
           /\ UNCHANGED <<owner, doc, saved, auth, tokens>>
Next == Capture \/ Delete \/ Restore \/ FailTokens \/ Replace
NoRevival == owner \/ ~doc
Atomic == auth = tokens
Budget == retained = "old"
====
