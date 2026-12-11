-------------------------- MODULE StorageGcsCancelRoute --------------------------
CONSTANT Fault

VARIABLES target, uploadId, listener, spill, sessionActive, objectPresent, response
vars == <<target, uploadId, listener, spill, sessionActive, objectPresent, response>>

Init ==
  /\ target \in {"upload", "object"}
  /\ uploadId \in {"missing", "empty", "unknown", "active"}
  /\ listener \in {"dedicated", "shared"}
  /\ spill \in BOOLEAN
  /\ sessionActive = TRUE
  /\ objectPresent = TRUE
  /\ response = 0

Delete ==
  /\ response = 0
  /\ LET routedTarget == IF Fault = "swap_route" /\ listener = "shared" /\ target = "object"
                        THEN "upload" ELSE target
         missing == uploadId = "missing" \/ (Fault = "empty_is_missing" /\ uploadId = "empty")
     IN IF routedTarget = "object"
        THEN /\ objectPresent' = FALSE
             /\ UNCHANGED sessionActive
             /\ response' = 204
        ELSE /\ UNCHANGED objectPresent
             /\ sessionActive' = (uploadId # "active")
             /\ response' = IF missing THEN 400 ELSE IF uploadId = "active" THEN 499 ELSE 404
  /\ UNCHANGED <<target, uploadId, listener, spill>>

Done == response # 0 /\ UNCHANGED vars
Next == Delete \/ Done
Spec == Init /\ [][Next]_vars

UploadIdStatus == response # 0 /\ target = "upload" =>
  response = (CASE uploadId = "missing" -> 400 [] uploadId = "active" -> 499 [] OTHER -> 404)

RouteOwnsState == response # 0 =>
  IF target = "object"
  THEN ~objectPresent /\ sessionActive /\ response = 204
  ELSE objectPresent /\ (sessionActive = (uploadId # "active"))
=============================================================================
