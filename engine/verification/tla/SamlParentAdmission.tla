-------------------------- MODULE SamlParentAdmission --------------------------
EXTENDS Naturals

CONSTANTS BypassDisabled, ClearOnDisable

VARIABLES tenantsEnabled, projectValue, tenantValue, transition
vars == <<tenantsEnabled, projectValue, tenantValue, transition>>

Values == 0..2
Scopes == {"project", "tenant"}
Operations == {"read", "write", "delete"}
InitialTransition == [kind |-> "toggle", scope |-> "tenant", admitted |-> TRUE,
                      priorTenant |-> 0, priorProject |-> 0]

Init ==
  /\ tenantsEnabled = TRUE
  /\ projectValue = 0
  /\ tenantValue = 0
  /\ transition = InitialTransition

Toggle ==
  /\ tenantsEnabled' = ~tenantsEnabled
  /\ tenantValue' = IF tenantsEnabled /\ ClearOnDisable THEN 0 ELSE tenantValue
  /\ UNCHANGED projectValue
  /\ transition' = [InitialTransition EXCEPT !.priorTenant = tenantValue, !.priorProject = projectValue]

Access(scope, kind, value) ==
  LET admitted == scope = "project" \/ tenantsEnabled \/ BypassDisabled
      changed == admitted /\ kind /= "read"
      replacement == IF kind = "delete" THEN 0 ELSE value
  IN
  /\ UNCHANGED tenantsEnabled
  /\ projectValue' = IF changed /\ scope = "project" THEN replacement ELSE projectValue
  /\ tenantValue' = IF changed /\ scope = "tenant" THEN replacement ELSE tenantValue
  /\ transition' = [kind |-> kind, scope |-> scope, admitted |-> admitted,
                    priorTenant |-> tenantValue, priorProject |-> projectValue]

Next == Toggle \/ \E scope \in Scopes, kind \in Operations, value \in 1..2 : Access(scope, kind, value)
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ tenantsEnabled \in BOOLEAN
  /\ projectValue \in Values
  /\ tenantValue \in Values
  /\ transition \in [kind : Operations \cup {"toggle"}, scope : Scopes, admitted : BOOLEAN,
                      priorTenant : Values, priorProject : Values]
TenantAdmission ==
  (transition.kind /= "toggle" /\ transition.scope = "tenant") =>
    transition.admitted = tenantsEnabled
ProjectAdmission ==
  (transition.kind /= "toggle" /\ transition.scope = "project") => transition.admitted
TogglePreserves ==
  transition.kind = "toggle" =>
    /\ tenantValue = transition.priorTenant
    /\ projectValue = transition.priorProject
NoCrossScopeWrite ==
  transition.kind /= "toggle" =>
    IF transition.scope = "project" THEN tenantValue = transition.priorTenant
    ELSE projectValue = transition.priorProject
DenialPreserves ==
  ~transition.admitted =>
    /\ tenantValue = transition.priorTenant
    /\ projectValue = transition.priorProject
==============================================================================
