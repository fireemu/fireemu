---- MODULE AuthProviderConfigsEmulator ----
EXTENDS Naturals
Scopes == {"project", "tenant"}
Kinds == {"oidc", "saml", "didp"}
Keys == Scopes \X Kinds
VARIABLES rows, present, enabled, captured
vars == <<rows, present, enabled, captured>>
Init == /\ rows = [k \in Keys |-> 0]
        /\ present = {} /\ enabled = {} /\ captured = FALSE
Create(k) == /\ rows[k] = 0
             /\ rows' = [rows EXCEPT ![k] = 1]
             /\ present' = present \cup {k}
             /\ UNCHANGED <<enabled, captured>>
Patch(k) == /\ rows[k] # 0
            /\ rows' = [rows EXCEPT ![k] = 2]
            /\ enabled' = enabled \cup {k}
            /\ UNCHANGED <<present, captured>>
Delete(k) == /\ rows[k] # 0
             /\ rows' = [rows EXCEPT ![k] = 0]
             /\ present' = present \ {k}
             /\ enabled' = enabled \ {k}
             /\ UNCHANGED captured
Reset == /\ rows' = [k \in Keys |-> IF k[1] = "tenant" THEN 0 ELSE rows[k]]
         /\ present' = {k \in present : k[1] = "project"}
         /\ enabled' = {k \in enabled : k[1] = "project"}
         /\ UNCHANGED captured
Capture == /\ captured' = TRUE /\ UNCHANGED <<rows, present, enabled>>
Restore == /\ captured /\ UNCHANGED vars
Next == Reset \/ Capture \/ Restore \/ (\E k \in Keys : Create(k) \/ Patch(k) \/ Delete(k))
Spec == Init /\ [][Next]_vars
Scoped == /\ present = {k \in Keys : rows[k] # 0}
          /\ enabled = {k \in Keys : rows[k] = 2}
====
