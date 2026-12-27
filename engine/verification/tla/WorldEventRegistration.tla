----------------------- MODULE WorldEventRegistration -----------------------
EXTENDS Naturals
CONSTANTS RawFdToken, KeepReadyOnDel
VARIABLES owner, gen, batch, ready, delivery
vars == <<owner, gen, batch, ready, delivery>>

\* Two reusable descriptors, each with a stable slot. A captured event retains
\* its origin even if the slot changes hands before the batch is dispatched.
Slots == 1..2
Worlds == 1..2
Registration(s) == [slot |-> s, world |-> owner[s], generation |-> gen[s]]
Live == {Registration(s) : s \in {t \in Slots : owner[t] # 0}}
Init == /\ owner = [s \in Slots |-> 0]
        /\ gen = [s \in Slots |-> 0]
        /\ batch = {} /\ ready = {} /\ delivery = {}

Add(s, w) == /\ owner[s] = 0 /\ gen[s] < 2
             /\ owner' = [owner EXCEPT ![s] = w]
             /\ gen' = [gen EXCEPT ![s] = @ + 1]
             /\ UNCHANGED <<batch, ready, delivery>>
Del(s) == /\ owner[s] # 0
          /\ owner' = [owner EXCEPT ![s] = 0]
          /\ ready' = IF KeepReadyOnDel THEN ready ELSE ready \ {Registration(s)}
          /\ UNCHANGED <<gen, batch, delivery>>
Wait == /\ batch = {} /\ batch' \in SUBSET Live
        /\ UNCHANGED <<owner, gen, ready, delivery>>
Dispatch(e) ==
  LET s == e.slot
      accept == owner[s] # 0 /\ (RawFdToken \/ gen[s] = e.generation)
  IN /\ batch' = batch \ {e}
     /\ ready' = IF accept THEN ready \cup {Registration(s)} ELSE ready
     /\ delivery' = IF accept THEN {<<e, Registration(s)>>} ELSE {}
     /\ UNCHANGED <<owner, gen>>
Pop(e) == /\ ready' = ready \ {e}
          /\ delivery' = {<<e, Registration(e.slot)>>}
          /\ UNCHANGED <<owner, gen, batch>>
Next == \/ \E s \in Slots : Del(s) \/ (\E w \in Worlds : Add(s, w))
        \/ Wait
        \/ \E e \in batch : Dispatch(e)
        \/ \E e \in ready : Pop(e)
Spec == Init /\ [][Next]_vars

\* Compare with the registration at delivery time, before any subsequent delete.
EventNamesLiveRegistration == \A d \in delivery : d[1] = d[2] /\ d[2].world \in Worlds
ReadyListIsLive == ready \subseteq Live
=============================================================================
