---------------------- MODULE FunctionsEventLateResult ----------------------
EXTENDS Naturals
CONSTANTS BlockSpare, SettleLate
VARIABLES attempt, oldLate, done, peer
vars == <<attempt, oldLate, done, peer>>
Init ==
  /\ attempt = 1
  /\ oldLate = FALSE
  /\ done = FALSE
  /\ peer = FALSE
Timeout ==
  /\ attempt = 1
  /\ attempt' = 0
  /\ oldLate' = TRUE
  /\ UNCHANGED <<done, peer>>
StartPeer ==
  /\ attempt = 0 /\ oldLate /\ ~peer /\ ~BlockSpare
  /\ peer' = TRUE
  /\ UNCHANGED <<attempt, oldLate, done>>
Retry ==
  /\ attempt = 0 /\ ~done /\ oldLate /\ ~peer
  /\ attempt' = 2
  /\ UNCHANGED <<oldLate, done, peer>>
Late ==
  /\ oldLate
  /\ oldLate' = FALSE
  /\ done' = IF SettleLate /\ attempt = 2 THEN TRUE ELSE done
  /\ UNCHANGED <<attempt, peer>>
Next == Timeout \/ StartPeer \/ Retry \/ Late \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
SpareAllowsPeer == (attempt = 0 /\ oldLate /\ ~peer) => ENABLED StartPeer
LateCannotSettleRetry == ~done
=============================================================================
