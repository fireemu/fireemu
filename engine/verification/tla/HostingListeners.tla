---- MODULE HostingListeners ----
EXTENDS Naturals
CONSTANT Sites
VARIABLES phase, roots, listeners
vars == <<phase, roots, listeners>>
Init == /\ phase = "binding" /\ roots = 0 /\ listeners = 0
Next ==
  \/ /\ phase = "binding" /\ roots = listeners /\ roots < Sites
     /\ roots' = roots + 1 /\ UNCHANGED <<phase, listeners>>
  \/ /\ phase = "binding" /\ roots > listeners
     /\ listeners' = listeners + 1 /\ UNCHANGED <<phase, roots>>
  \/ /\ phase = "binding" /\ listeners = Sites
     /\ phase' = "ready" /\ UNCHANGED <<roots, listeners>>
  \/ /\ phase \in {"ready", "binding"} /\ phase' = "closed"
     /\ roots' = 0 /\ listeners' = 0
  \/ /\ phase = "closed" /\ UNCHANGED vars
Safety == /\ listeners <= roots /\ roots <= Sites
          /\ (phase = "ready" => listeners = Sites)
          /\ (phase = "closed" => roots = 0 /\ listeners = 0)
====
