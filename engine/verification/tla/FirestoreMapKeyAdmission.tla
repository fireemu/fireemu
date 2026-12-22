---------------------- MODULE FirestoreMapKeyAdmission ----------------------
EXTENDS Naturals
CONSTANT LoseOnRefusal
VARIABLES stage, operation, decodeOK, contextOK, stored
vars == <<stage, operation, decodeOK, contextOK, stored>>
Init == /\ stage = "decode"
        /\ operation \in {"write", "query"}
        /\ decodeOK \in BOOLEAN
        /\ contextOK \in BOOLEAN
        /\ stored = "previous"
Decode == /\ stage = "decode"
          /\ stage' = IF decodeOK THEN "validate" ELSE "decoderRefusal"
          /\ UNCHANGED <<operation, decodeOK, contextOK, stored>>
Validate == /\ stage = "validate"
            /\ stage' = IF contextOK THEN "accepted" ELSE "contextRefusal"
            /\ stored' = IF operation = "write" /\ (contextOK \/ LoseOnRefusal)
                         THEN "candidate" ELSE stored
            /\ UNCHANGED <<operation, decodeOK, contextOK>>
Next == Decode \/ Validate \/ (stage \in {"accepted","decoderRefusal","contextRefusal"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
StoredOnlyAfterSuccessfulWrite == (stored = "candidate") <=> (stage = "accepted" /\ operation = "write")
DecoderPrecedesContext == (stage = "contextRefusal") => decodeOK
=============================================================================
