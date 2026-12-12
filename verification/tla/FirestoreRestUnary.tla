-------------------------- MODULE FirestoreRestUnary --------------------------
CONSTANT Fault
VARIABLES strict, op, operand, stage, reply
vars == <<strict, op, operand, stage, reply>>

Operators == {"name", "number", "case", "badName", "boolean", "overflow", "unknown", "null"}
Operands == {"valid", "missing", "null", "badType", "badPath", "missingPath"}
Request ==
    /\ strict \in BOOLEAN /\ op \in Operators /\ operand \in Operands
    /\ stage = "schema"
    /\ reply = "pending"

Finish(value) == /\ stage' = "done" /\ reply' = value
Continue(target) == /\ stage' = target /\ UNCHANGED reply

CheckSchema ==
    /\ stage = "schema"
    /\ IF strict /\ Fault # "skip" /\ (op \in {"badName", "boolean"} \/ operand = "badType")
       THEN Finish("BadRequest")
       ELSE Continue("parse")

Parse ==
    /\ stage = "parse"
    /\ IF op = "badName" \/ (~strict /\ op = "case") THEN Finish("unknownName")
       ELSE IF op \in {"boolean", "overflow"} \/ (~strict /\ op = "null") THEN Finish("wrongType")
       ELSE IF operand \in {"badType", "missingPath"} \/ (~strict /\ operand = "null") THEN Finish("fieldRequired")
       ELSE Continue("decode")

Decode ==
    /\ stage = "decode"
    /\ IF operand \in {"missing", "null"} THEN Finish("operandRequired")
       ELSE IF operand = "badPath" THEN Finish("invalidPath")
       ELSE IF op \in {"unknown", "null"} THEN Finish("unknownNumber")
       ELSE Finish("ok")

Next == \/ /\ stage = "done"
           /\ strict' \in BOOLEAN /\ op' \in Operators /\ operand' \in Operands
           /\ stage' = "schema" /\ reply' = "pending"
        \/ /\ UNCHANGED <<strict, op, operand>> /\ (CheckSchema \/ Parse \/ Decode)
Spec == Request /\ [][Next]_vars

SchemaFirst == strict /\ (operand = "badType" \/ op \in {"badName", "boolean"})
               => stage = "schema" \/ (stage = "done" /\ reply = "BadRequest")
Delivery == (reply = "pending") = (stage # "done")
Accept == stage = "done" => (reply = "ok") = (operand = "valid" /\ (op \in {"name", "number"} \/ (strict /\ op = "case")))
Precedence == stage = "done" /\ operand = "badPath" /\ op = "unknown" => reply = "invalidPath"
=============================================================================
