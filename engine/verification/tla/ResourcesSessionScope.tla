---- MODULE ResourcesSessionScope ----
EXTENDS FiniteSets

CONSTANT AllowForeign, ExposeOnRefusal
DefaultNames == {"default-snapshot"}
NamedNames == {"named-snapshot"}
VARIABLES registered, defaultRoots, namedRoots, report
vars == <<registered, defaultRoots, namedRoots, report>>

Init ==
  /\ registered = FALSE
  /\ defaultRoots = {}
  /\ namedRoots = {}
  /\ report = {}

Create ==
  /\ ~registered
  /\ registered' = TRUE
  /\ namedRoots' = {}
  /\ UNCHANGED <<defaultRoots, report>>

Delete ==
  /\ registered
  /\ registered' = FALSE
  /\ namedRoots' = {}
  /\ UNCHANGED <<defaultRoots, report>>

CaptureDefault ==
  /\ defaultRoots' = DefaultNames
  /\ UNCHANGED <<registered, namedRoots, report>>

CaptureNamed ==
  /\ registered
  /\ namedRoots' = NamedNames
  /\ UNCHANGED <<registered, defaultRoots, report>>

Read(scope, authorized) ==
  LET exists == scope = "default" \/ (scope = "named" /\ registered)
      expected == IF scope = "default" THEN defaultRoots ELSE namedRoots
      visible == IF AllowForeign /\ scope = "named" THEN expected \cup defaultRoots ELSE expected
      status == IF ~authorized THEN 403 ELSE IF exists THEN 200 ELSE 404
  IN /\ report' = {[scope |-> scope, status |-> status, expected |-> expected,
                    roots |-> IF status = 200 \/ ExposeOnRefusal THEN visible ELSE {}]}
     /\ UNCHANGED <<registered, defaultRoots, namedRoots>>

Next ==
  Create \/ Delete \/ CaptureDefault \/ CaptureNamed
  \/ (\E s \in {"default", "named", "missing"}, a \in BOOLEAN: Read(s, a))
Spec == Init /\ [][Next]_vars

Scoped ==
  \A r \in report:
    r.status = 200 => r.roots = r.expected

NoRefusedDisclosure ==
  \A r \in report:
    r.status # 200 => r.roots = {}

NoStaleSnapshots == ~registered => namedRoots = {}
====
