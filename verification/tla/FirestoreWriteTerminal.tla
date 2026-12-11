----------------------- MODULE FirestoreWriteTerminal -----------------------
EXTENDS Naturals
VARIABLES request, input, elapsed, status, responded, production, attachment
vars == <<request, input, elapsed, status, responded, production, attachment>>
Init ==
  /\ request \in {"firstToken", "emptyWrite", "ordinaryEnd"}
  /\ responded = (request # "firstToken")
  /\ production \in BOOLEAN
  /\ input \in {"open", "end", "next"}
  /\ elapsed = FALSE /\ status = "pending" /\ attachment = FALSE
Waiting == request = "firstToken" /\ input = "open" /\ ~elapsed
Receive ==
  /\ status = "pending" /\ Waiting
  /\ input' \in {"end", "next"}
  /\ UNCHANGED <<request, elapsed, status, responded, production, attachment>>
Timeout ==
  /\ status = "pending" /\ Waiting /\ elapsed' = TRUE
  /\ UNCHANGED <<request, input, status, responded, production, attachment>>
Finish ==
  /\ status = "pending" /\ ~Waiting
  /\ status' = IF input = "end" \/ request = "ordinaryEnd" THEN "ok"
               ELSE IF request = "emptyWrite" THEN "invalid" ELSE "aborted"
  /\ attachment' = (production /\ responded)
  /\ UNCHANGED <<request, input, elapsed, responded, production>>
Next == Receive \/ Timeout \/ Finish \/ (status # "pending" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Grace == request = "firstToken" /\ status = "aborted" => elapsed \/ input = "next"
EndWins == input = "end" => status \in {"pending", "ok"}
Attachment == attachment = (production /\ responded /\ status \in {"ok", "invalid"})
=============================================================================
