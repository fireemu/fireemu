---- MODULE FunctionsFollowing ----
EXTENDS Naturals
CONSTANT IgnoreFreeze
VARIABLES following, remaining, executed, armed, violation
Init == /\ following = FALSE /\ remaining = 2 /\ executed = 0 /\ armed = FALSE /\ violation = FALSE
Switch == /\ following' = ~following /\ armed' = (~following /\ remaining > 0)
          /\ UNCHANGED <<remaining, executed, violation>>
Fire(auto) == /\ remaining > 0 /\ (~auto \/ armed \/ IgnoreFreeze)
              /\ remaining' = remaining - 1 /\ executed' = executed + 1
              /\ armed' = (following /\ remaining' > 0)
              /\ violation' = (violation \/ (auto /\ ~following)) /\ UNCHANGED following
Next == Switch \/ Fire(TRUE) \/ Fire(FALSE)
Preserved == (remaining + executed = 2) /\ (armed = (following /\ remaining > 0))
Frozen == ~violation
====
