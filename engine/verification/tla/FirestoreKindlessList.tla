--------------------------- MODULE FirestoreKindlessList ---------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT MatchParent, ResumeAfterCursor, BindToken, CanonicalCursor

VARIABLES docs, snapshot, query, pages, token
vars == <<docs, snapshot, query, pages, token>>

Parents == {"root", "nested"}
Collections == {"any", "alpha", "beta"}
Queries == Parents \X Collections
NoToken == 0
Universe == 1..6
Parent(d) == IF d \in {1, 2, 3} THEN "root" ELSE "nested"
Collection(d) == IF d \in {1, 4, 6} THEN "alpha" ELSE "beta"
Direct(d) == d \notin {3, 6}
Matches(d, q) == Direct(d) /\ Parent(d) = q[1] /\ (q[2] = "any" \/ Collection(d) = q[2])
Candidates(q, data) ==
  {d \in data : Direct(d) /\ (~MatchParent \/ Parent(d) = q[1]) /\ (q[2] = "any" \/ Collection(d) = q[2])}
Minimum(set) == CHOOSE d \in set : \A other \in set : d <= other
(* Documents 1 and 2 stand for a/x and a-/y, whose raw resource strings reverse the path order. *)
RawOrder(d) == IF d = 1 THEN 2 ELSE IF d = 2 THEN 1 ELSE d
NextPage(q, data, after, canonical) ==
  LET candidates == {d \in Candidates(q, data) :
    IF canonical THEN d > after ELSE RawOrder(d) > RawOrder(after)} IN
    IF candidates = {} THEN <<>> ELSE <<Minimum(candidates)>>
TokenFor(page, q, data) ==
  IF Len(page) = 0 THEN NoToken
  ELSE IF NextPage(q, data, page[1], TRUE) = <<>> THEN NoToken
  ELSE page[1]

Init ==
  /\ docs = Universe
  /\ snapshot = {}
  /\ query = <<"root", "any">>
  /\ pages = <<>>
  /\ token = NoToken

Delete ==
  \E d \in docs :
    /\ docs' = docs \ {d}
    /\ UNCHANGED <<snapshot, query, pages, token>>

Start(q) ==
  LET page == NextPage(q, docs, NoToken, TRUE) IN
    /\ snapshot' = docs
    /\ query' = q
    /\ pages' = page
    /\ token' = TokenFor(page, q, docs)
    /\ UNCHANGED docs

Continue(q) ==
  /\ token # NoToken
  /\ IF ~BindToken \/ q = query THEN
       LET after == IF ResumeAfterCursor THEN token ELSE NoToken
           page == NextPage(q, snapshot, after, CanonicalCursor)
       IN /\ pages' = pages \o page
          /\ token' = TokenFor(page, q, snapshot)
     ELSE UNCHANGED <<pages, token>>
  /\ UNCHANGED <<docs, snapshot, query>>

Next ==
  \/ Delete
  \/ \E q \in Queries : Start(q)
  \/ \E q \in Queries : Continue(q)

Spec == Init /\ [][Next]_vars

Scope ==
  \A i \in DOMAIN pages : pages[i] \in snapshot /\ Matches(pages[i], query)

Advances ==
  \A i, j \in DOMAIN pages : i < j => pages[i] < pages[j]

Complete ==
  token = NoToken =>
    {pages[i] : i \in DOMAIN pages} = {d \in snapshot : Matches(d, query)}

Cursor ==
  token # NoToken =>
    /\ Len(pages) > 0
    /\ token = pages[Len(pages)]
    /\ \E d \in snapshot : Matches(d, query) /\ token < d

=============================================================================
