------------------------ MODULE FunctionsControlHeaders ------------------------
EXTENDS Naturals
CONSTANT CarryPrevious
VARIABLES phase, last, diagnostic, refused, cached, payload
vars == <<phase, last, diagnostic, refused, cached, payload>>
Init == /\ phase = "waiting" /\ last = FALSE
        /\ diagnostic = FALSE /\ refused = FALSE /\ cached = FALSE /\ payload = "none"
Request == /\ phase = "waiting"
           /\ diagnostic' \in BOOLEAN /\ refused' \in BOOLEAN
           /\ phase' = "pending" /\ payload' = "none"
           /\ UNCHANGED <<last, cached>>
Reply == /\ phase = "pending" /\ phase' = "answered"
         /\ cached' = ~(IF CarryPrevious THEN last ELSE diagnostic)
         /\ payload' = IF refused THEN "error" ELSE "data"
         /\ UNCHANGED <<diagnostic, refused, last>>
Again == /\ phase = "answered" /\ phase' = "waiting" /\ last' = diagnostic
         /\ UNCHANGED <<diagnostic, refused, cached, payload>>
Next == Request \/ Reply \/ Again
PerRequest == phase = "answered" => cached = ~diagnostic
Refusal == phase = "answered" /\ refused => payload = "error"
===============================================================================
