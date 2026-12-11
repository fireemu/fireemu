------------------------- MODULE FunctionsDiscovery -------------------------
EXTENDS Naturals

(* A worker hello stages one registry and its ignored-export diagnostics. The control read
   may see the prior registry on failure but cannot mix successful and staged generations. *)
CONSTANT EarlyDiagnostics
VARIABLES registry, ignored, staged, observed
vars == <<registry, ignored, staged, observed>>

Init ==
  /\ registry = 0
  /\ ignored = 0
  /\ staged = 0
  /\ observed = <<0, 0>>

Stage ==
  /\ staged = 0
  /\ registry < 2
  /\ staged' = registry + 1
  /\ ignored' = IF EarlyDiagnostics THEN staged' ELSE ignored
  /\ UNCHANGED <<registry, observed>>

Discard ==
  /\ staged # 0
  /\ staged' = 0
  /\ UNCHANGED <<registry, ignored, observed>>

Publish ==
  /\ staged # 0
  /\ registry' = staged
  /\ ignored' = staged
  /\ staged' = 0
  /\ UNCHANGED observed

Read ==
  /\ observed' = <<registry, ignored>>
  /\ UNCHANGED <<registry, ignored, staged>>

Spec == Init /\ [][Stage \/ Discard \/ Publish \/ Read]_vars
SameGeneration == /\ registry = ignored
                  /\ observed[1] = observed[2]
=============================================================================
