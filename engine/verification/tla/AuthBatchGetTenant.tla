------------------------- MODULE AuthBatchGetTenant -------------------------
(* One emulator request is atomic. Admin writes can create a missing tenant.
   The old batchGet path without a query selector used the same creation rule. *)
CONSTANT CreateOnRead
VARIABLES registered, before, operation
Init == /\ registered = FALSE
        /\ before = FALSE
        /\ operation = "start"

Next == /\ operation' \in {"write", "pathRead", "queryRead"}
        /\ before' = registered
        /\ registered' = (registered \/ operation' = "write" \/
                          (CreateOnRead /\ operation' = "pathRead"))

ReadOnly == operation \in {"pathRead", "queryRead"} => registered = before
=============================================================================
