-------------------------- MODULE Re2Iteration --------------------------
EXTENDS Naturals
CONSTANT N
VARIABLES cursor, previous, done, count
Init == /\ cursor = 0 /\ previous = 0 /\ done = FALSE /\ count = 0
Hit == /\ ~done
       /\ \E start \in cursor..N : \E finish \in start..N :
            /\ previous' = cursor
            /\ cursor' = IF start = finish THEN finish + 1 ELSE finish
            /\ done' = (cursor' > N)
            /\ count' = count + 1
Next == Hit \/ (/\ done' = TRUE /\ UNCHANGED <<cursor, previous, count>>)
Safety == /\ cursor \in 0..(N + 1)
          /\ count <= cursor
          /\ (count > 0 => previous < cursor)
          /\ (cursor > N => done)
=============================================================================
