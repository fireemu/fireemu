---------------------------- MODULE StorageVersioning ----------------------------
(* Object versioning of one bucket, as native/services/femu_storage.c implements it. Both profiles use the
   configuration flag, overwrite, GCS delete transitions and generation GET. The public bit describes
   the strict profile:
   - a write makes a new live generation; over a live one in a versioned bucket the old one becomes noncurrent
     (events: finalized(new), then archived(old)); in an unversioned bucket the old one is gone;
   - a plain delete archives the live generation in a versioned bucket (event archived) and removes it otherwise
     (event deleted);
   - a delete by number removes that generation, live or noncurrent, for good (event deleted); an unknown one is 404;
   - makePublic sets the public bit of the live generation only; a new generation starts private;
   - versioning can be switched on and off at any time.
   The events are kept as the sets of generations each kind named, and the order inside one step is checked as an
   action property, which keeps the state space small. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Names, MaxGen

VARIABLES versioned, live, old, nextGen, finalized, archived, deleted, public, lastStep

vars == <<versioned, live, old, nextGen, finalized, archived, deleted, public, lastStep>>

None == 0
Gens == 1..MaxGen

Init ==
  /\ versioned = FALSE
  /\ live = [n \in Names |-> None]
  /\ old = {}
  /\ nextGen = 1
  /\ finalized = {}
  /\ archived = {}
  /\ deleted = {}
  /\ public = {}
  /\ lastStep = <<"init">>

SetVersioning(b) ==
  /\ versioned' = b
  /\ lastStep' = <<"versioning">>
  /\ UNCHANGED <<live, old, nextGen, finalized, archived, deleted, public>>

\* finalized(new) first, then archived(old): the step records both, in that order.
Put(n) ==
  /\ nextGen <= MaxGen
  /\ LET g == nextGen IN
     /\ live' = [live EXCEPT ![n] = g]
     /\ nextGen' = nextGen + 1
     /\ finalized' = finalized \cup {g}
     /\ IF live[n] # None /\ versioned
          THEN /\ old' = old \cup {<<n, live[n]>>}
               /\ archived' = archived \cup {live[n]}
               /\ lastStep' = <<"put", g, live[n]>>
          ELSE /\ old' = old
               /\ archived' = archived
               /\ lastStep' = <<"put", g, None>>
     /\ UNCHANGED <<versioned, deleted, public>>

PlainDelete(n) ==
  /\ live[n] # None
  /\ live' = [live EXCEPT ![n] = None]
  /\ IF versioned
       THEN /\ old' = old \cup {<<n, live[n]>>}
            /\ archived' = archived \cup {live[n]}
            /\ UNCHANGED deleted
       ELSE /\ old' = old
            /\ deleted' = deleted \cup {live[n]}
            /\ UNCHANGED archived
  /\ lastStep' = <<"delete", live[n]>>
  /\ UNCHANGED <<versioned, nextGen, finalized, public>>

DeleteByNumber(n, g) ==
  /\ \/ /\ live[n] = g /\ g # None
        /\ live' = [live EXCEPT ![n] = None]
        /\ UNCHANGED old
     \/ /\ <<n, g>> \in old
        /\ old' = old \ {<<n, g>>}
        /\ UNCHANGED live
  /\ deleted' = deleted \cup {g}
  /\ lastStep' = <<"deleteGen", g>>
  /\ UNCHANGED <<versioned, nextGen, finalized, archived, public>>

MakePublic(n) ==
  /\ live[n] # None
  /\ public' = public \cup {live[n]}
  /\ lastStep' = <<"public", live[n]>>
  /\ UNCHANGED <<versioned, live, old, nextGen, finalized, archived, deleted>>

Next ==
  \/ \E b \in BOOLEAN : SetVersioning(b)
  \/ \E n \in Names : Put(n) \/ PlainDelete(n) \/ MakePublic(n)
  \/ \E n \in Names, g \in Gens : DeleteByNumber(n, g)

Spec == Init /\ [][Next]_vars

(* --- Invariants --- *)

TypeOK ==
  /\ versioned \in BOOLEAN
  /\ live \in [Names -> 0..MaxGen]
  /\ old \subseteq (Names \X Gens)
  /\ nextGen \in 1..(MaxGen + 1)
  /\ finalized \cup archived \cup deleted \cup public \subseteq Gens

\* A generation belongs to one name, and is live or noncurrent, never both.
OneHome ==
  /\ \A n \in Names : live[n] # None => \A m \in Names : <<m, live[n]>> \notin old
  /\ \A n, m \in Names : (n # m /\ live[n] # None) => live[n] # live[m]
  /\ \A p, q \in old : p[2] = q[2] => p = q

\* The live generation of a name is newer than every noncurrent one of it (the listing merge relies on it).
LiveIsNewest == \A n \in Names : \A p \in old : (p[1] = n /\ live[n] # None) => p[2] < live[n]

\* Every generation was drawn once, and every one drawn was finalized.
Drawn == /\ \A n \in Names : live[n] < nextGen
         /\ \A p \in old : p[2] < nextGen
         /\ finalized = 1..(nextGen - 1)

\* Archived only after it was finalized; a deleted generation is held nowhere.
ArchivedAfterFinalized == archived \subseteq finalized
DeletedIsGone == \A g \in deleted : (\A n \in Names : live[n] # g) /\ (\A p \in old : p[2] # g)

Invariants == TypeOK /\ OneHome /\ LiveIsNewest /\ Drawn /\ ArchivedAfterFinalized /\ DeletedIsGone

(* --- Step properties --- *)

\* Within one write, the archived generation is the one replaced, never the new one.
ArchiveIsTheOldOne == [][lastStep'[1] = "put" => lastStep'[3] # lastStep'[2]]_vars

\* Changing the configuration keeps all generations already held, including after disabling it.
ToggleKeepsGenerations == [][lastStep'[1] = "versioning" => UNCHANGED <<live, old>>]_vars

\* An overwrite while versioning is disabled replaces the live generation and does not change the archive.
DisabledOverwriteKeepsArchive == [][(lastStep'[1] = "put" /\ ~versioned) => old' = old]_vars

\* A plain delete preserves history and archives exactly the removed generation when versioning is enabled.
PlainDeleteFollowsVersioning ==
  [][lastStep'[1] = "delete" =>
       LET g == lastStep'[2] IN
         /\ (\A n \in Names : live'[n] # g)
         /\ IF versioned
              THEN \E n \in Names : live[n] = g /\ old' = old \cup {<<n, g>>}
              ELSE old' = old]_vars

\* A numbered delete removes precisely the selected generation and keeps every other generation.
NumberedDeletePreservesOtherGenerations ==
  [][lastStep'[1] = "deleteGen" =>
       LET g == lastStep'[2] IN
         /\ old' = {p \in old : p[2] # g}
         /\ \A n \in Names : live'[n] = IF live[n] = g THEN None ELSE live[n]]_vars

\* A generation is deleted at most once and never archived after its deletion.
DeletedOnce == [][/\ \A g \in deleted' \ deleted : g \notin deleted
                  /\ (archived' \ archived) \cap deleted = {}
                  /\ deleted \subseteq deleted']_vars

\* The public URL reads the live generation's bit: a new live generation never inherits it.
NewIsPrivate == [][\A n \in Names : (live'[n] # live[n] /\ live'[n] # None) => live'[n] \notin public']_vars
=============================================================================
