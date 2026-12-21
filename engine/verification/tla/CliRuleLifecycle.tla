-------------------------- MODULE CliRuleLifecycle --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Retained
VARIABLES phase, declared, validated, installed, held, released, ok
vars == <<phase, declared, validated, installed, held, released, ok>>

\* Model a small resolver. The text table must cover every admitted binding.
Limit == 4
Span == IF declared <= Limit THEN declared ELSE Limit
Init ==
    /\ declared \in 0..(Limit + 1)
    /\ phase = "prepare" /\ validated = 0 /\ installed = 0
    /\ held = {} /\ released = {} /\ ok = FALSE

Prepare ==
    /\ phase = "prepare"
    /\ phase' = IF declared > Limit THEN "clean" ELSE "validate"
    /\ UNCHANGED <<validated, installed, held, released, ok>>

\* Successful reads retain one text each. A failed read or validation stops the pass.
Validate ==
    /\ phase = "validate"
    /\ IF validated = declared
       THEN /\ phase' = "install" /\ UNCHANGED <<validated, held>>
       ELSE \/ /\ phase' = "clean" /\ UNCHANGED <<validated, held>>
            \/ /\ phase' = "validate" /\ held' = held \cup {validated}
               /\ validated' = validated + 1
    /\ UNCHANGED <<installed, released, ok>>

Install ==
    /\ phase = "install"
    /\ IF installed = declared
       THEN /\ phase' = "clean" /\ ok' = TRUE /\ UNCHANGED installed
       ELSE \/ /\ phase' = "clean" /\ UNCHANGED <<installed, ok>>
            \/ /\ phase' = "install" /\ installed' = installed + 1 /\ UNCHANGED ok
    /\ UNCHANGED <<validated, held, released>>

Clean ==
    /\ phase = "clean"
    /\ IF held = {}
       THEN /\ phase' = "done" /\ UNCHANGED <<held, released>>
       ELSE /\ phase' = "clean"
            /\ \E index \in held \cap (0..(Span - 1)):
                  /\ held' = held \ {index}
                  /\ released' = released \cup {index}
    /\ UNCHANGED <<validated, installed, ok>>

Progress == Prepare \/ Validate \/ Install \/ Clean
Next == UNCHANGED declared /\ (Progress \/ (phase = "done" /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Bounded == installed <= validated /\ validated <= Span /\ held \subseteq 0..(Retained - 1)
OnlyValidated == (installed > 0 \/ phase = "install") => (validated = declared /\ declared <= Limit)
NoDoubleRelease == held \cap released = {} /\ Cardinality(held) + Cardinality(released) = validated
Complete == ok => installed = declared
EmptyAtExit == phase = "done" => held = {}
Terminates == <>(phase = "done")
==============================================================================
