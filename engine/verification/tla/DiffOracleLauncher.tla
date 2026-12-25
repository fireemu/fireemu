-------------------- MODULE DiffOracleLauncher --------------------
EXTENDS Integers

CONSTANT SeparateAliasLocks
VARIABLES phase, owner, executable, snapshot
vars == <<phase, owner, executable, snapshot>>

Requests == 1..3
Namespaces == 1..2
Namespace(r) == IF r = 3 THEN 2 ELSE 1
Lock(r) == IF SeparateAliasLocks THEN r ELSE Namespace(r)

Init ==
    /\ phase = [r \in Requests |-> "ready"]
    /\ owner = [r \in Requests |-> 0]
    /\ executable = [n \in Namespaces |-> 0]
    /\ snapshot = [r \in Requests |-> 0]

Build(r) ==
    /\ phase[r] = "ready"
    /\ owner[Lock(r)] = 0
    /\ owner' = [owner EXCEPT ![Lock(r)] = r]
    /\ executable' = [executable EXCEPT ![Namespace(r)] = r]
    /\ phase' = [phase EXCEPT ![r] = "built"]
    /\ UNCHANGED snapshot

Copy(r) ==
    /\ phase[r] = "built"
    /\ owner[Lock(r)] = r
    /\ owner' = [owner EXCEPT ![Lock(r)] = 0]
    /\ snapshot' = [snapshot EXCEPT ![r] = executable[Namespace(r)]]
    /\ phase' = [phase EXCEPT ![r] = "copied"]
    /\ UNCHANGED executable

Run(r) ==
    /\ phase[r] = "copied"
    /\ phase' = [phase EXCEPT ![r] = "done"]
    /\ UNCHANGED <<owner, executable, snapshot>>

Done == /\ \A r \in Requests : phase[r] = "done"
        /\ UNCHANGED vars

Next == Done \/ \E r \in Requests : Build(r) \/ Copy(r) \/ Run(r)
Spec == Init /\ [][Next]_vars

OwnExecutable ==
    \A r \in Requests : phase[r] \in {"copied", "done"} => snapshot[r] = r

IndependentNamespace ==
    \A r \in Requests :
        (phase[r] = "ready" /\ (\A s \in Requests : Namespace(s) = Namespace(r) => phase[s] # "built"))
        => ENABLED Build(r)
=============================================================================
