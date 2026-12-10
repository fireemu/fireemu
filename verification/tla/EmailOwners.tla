------------------------------ MODULE EmailOwners ------------------------------
(* 1つのメールアドレスを複数のアカウントが持つときの索引（strictプロファイル）。参照実装（store.rs）は
   local_ids_for_email（持ち主の集合）と local_id_for_email（「いまの」持ち主1つ）を持つ:
   - add_email_owner（2016-2023）: 集合に足し、いまの持ち主にする。
   - remove_email_owner（2036-2051）: 集合から外し、いまの持ち主はだれを外しても消す（ほかの持ち主に移さない）。
   - users_by_email（5282）: 集合を作成順に。password_owner_by_email（5299）: いまの持ち主がいなければなし、
     いればパスワードを持つ最も早い持ち主、いなければいまの持ち主。email_owned_by_other（2009）: 集合で判定。
   - 本番は import（batchCreate）で重複を受け入れる（allow_shared_email、identity_toolkit.rs 12904）。サインアップ・
     管理者の作成・メールの変更は、ほかの持ち主がいれば EMAIL_EXISTS。
   C版（femu_auth.c）は「いまの持ち主」の鍵 email/<addr>（auth_email_key）をそのまま持ち、重複を受け入れた import
   のときだけ、それまでのいまの持ち主と取り込んだアカウントを emailown/<addr>/<uid>（値は記録の順番）に書く。
   記録は消さない（古くなってよい）。読むときに、アカウントがあり、いまそのアドレスを持つものだけを数える。
   RecordPrevious = FALSE は「それまでのいまの持ち主を記録しない」誤りの比較用（持ち主が1人消える）、
   TakenByAll = FALSE は「使われているか」をいまの持ち主の鍵だけで判定する誤りの比較用。 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Uids, MaxSeq, RecordPrevious, TakenByAll

None == "none"

VARIABLES
  live,      \* uid -> アカウントがあるか
  has,       \* uid -> そのアドレスを持つか
  pw,        \* uid -> パスワードを持つか
  created,   \* uid -> 作成の順番（参照の sequence）
  next,      \* 次の作成の順番
  refOwners, \* 参照: 持ち主の集合
  refActive, \* 参照: いまの持ち主
  cActive,   \* C版: email/<addr> の値
  cRec,      \* C版: emailown/<addr>/<uid> の記録（uid -> 順番、0 はなし）
  cNext      \* C版: 記録の次の順番

vars == <<live, has, pw, created, next, refOwners, refActive, cActive, cRec, cNext>>

Seqs == 0..MaxSeq

TypeOK ==
  /\ live \in [Uids -> BOOLEAN]
  /\ has \in [Uids -> BOOLEAN]
  /\ pw \in [Uids -> BOOLEAN]
  /\ created \in [Uids -> Seqs]
  /\ next \in 1..(MaxSeq + 1)
  /\ refOwners \subseteq Uids
  /\ refActive \in Uids \cup {None}
  /\ cActive \in Uids \cup {None}
  /\ cRec \in [Uids -> Seqs]
  /\ cNext \in 1..(MaxSeq + 1)

Init ==
  /\ live = [u \in Uids |-> FALSE]
  /\ has = [u \in Uids |-> FALSE]
  /\ pw = [u \in Uids |-> FALSE]
  /\ created = [u \in Uids |-> 0]
  /\ next = 1
  /\ refOwners = {}
  /\ refActive = None
  /\ cActive = None
  /\ cRec = [u \in Uids |-> 0]
  /\ cNext = 1

(* C版が持ち主と数えるもの: 記録があるか、いまの持ち主で、アカウントがあり、いまそのアドレスを持つ。 *)
COwners == {u \in Uids : (cRec[u] # 0 \/ cActive = u) /\ live[u] /\ has[u]}

CTaken(self) == IF TakenByAll THEN \E u \in COwners : u # self ELSE cActive # None /\ cActive # self

RefTaken(self) == \E u \in refOwners : u # self

(* サインアップ・管理者の作成: アドレスがほかの持ち主のものなら EMAIL_EXISTS（両方で同じ判定のとき作る）。 *)
Create(u, withPw) ==
  /\ ~live[u]
  /\ next <= MaxSeq
  /\ ~RefTaken(u)
  /\ ~CTaken(u)
  /\ live' = [live EXCEPT ![u] = TRUE]
  /\ has' = [has EXCEPT ![u] = TRUE]
  /\ pw' = [pw EXCEPT ![u] = withPw]
  /\ created' = [created EXCEPT ![u] = next]
  /\ next' = next + 1
  /\ refOwners' = refOwners \cup {u}
  /\ refActive' = u
  /\ cActive' = u
  /\ UNCHANGED <<cRec, cNext>>

(* import: 重複を受け入れる。C版は、ほかの持ち主がいるときだけ、それまでのいまの持ち主と自分を記録する。 *)
Import(u, withPw) ==
  /\ ~live[u]
  /\ next <= MaxSeq
  /\ cNext + 1 <= MaxSeq
  /\ live' = [live EXCEPT ![u] = TRUE]
  /\ has' = [has EXCEPT ![u] = TRUE]
  /\ pw' = [pw EXCEPT ![u] = withPw]
  /\ created' = [created EXCEPT ![u] = next]
  /\ next' = next + 1
  /\ refOwners' = refOwners \cup {u}
  /\ refActive' = u
  /\ cActive' = u
  /\ IF CTaken(u) \/ (TakenByAll /\ COwners # {})
       THEN LET prev == IF RecordPrevious /\ cActive # None /\ cActive # u /\ cRec[cActive] = 0 THEN {cActive} ELSE {}
                ordered == IF prev = {} THEN [x \in Uids |-> IF x = u THEN cNext ELSE cRec[x]]
                           ELSE [x \in Uids |-> IF x \in prev THEN cNext ELSE IF x = u THEN cNext + 1 ELSE cRec[x]]
            IN /\ cRec' = ordered
               /\ cNext' = IF prev = {} THEN cNext + 1 ELSE cNext + 2
       ELSE UNCHANGED <<cRec, cNext>>

(* 削除: このアドレスを持つアカウントなら、参照は集合から外し、いまの持ち主を消す。C版は email/<addr> を消す
   （auth_staged_remove_user）。記録は残る。別のアドレスのアカウントの削除はこのアドレスに触れない。 *)
Delete(u) ==
  /\ live[u]
  /\ live' = [live EXCEPT ![u] = FALSE]
  /\ has' = [has EXCEPT ![u] = FALSE]
  /\ IF has[u]
       THEN /\ refOwners' = refOwners \ {u}
            /\ refActive' = None
            /\ cActive' = None
       ELSE UNCHANGED <<refOwners, refActive, cActive>>
  /\ UNCHANGED <<pw, created, next, cRec, cNext>>

(* メールを別のアドレスへ変える: 参照は remove_email_owner と同じ。C版は古いアドレスの鍵を消す。 *)
MoveAway(u) ==
  /\ live[u] /\ has[u]
  /\ has' = [has EXCEPT ![u] = FALSE]
  /\ refOwners' = refOwners \ {u}
  /\ refActive' = None
  /\ cActive' = None
  /\ UNCHANGED <<live, pw, created, next, cRec, cNext>>

(* メールをこのアドレスへ変える: ほかの持ち主がいれば EMAIL_EXISTS。 *)
MoveHere(u) ==
  /\ live[u] /\ ~has[u]
  /\ ~RefTaken(u)
  /\ ~CTaken(u)
  /\ has' = [has EXCEPT ![u] = TRUE]
  /\ refOwners' = refOwners \cup {u}
  /\ refActive' = u
  /\ cActive' = u
  /\ UNCHANGED <<live, pw, created, next, cRec, cNext>>

Next ==
  \/ \E u \in Uids, p \in BOOLEAN : Create(u, p) \/ Import(u, p)
  \/ \E u \in Uids : Delete(u) \/ MoveAway(u) \/ MoveHere(u)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* 作成順で最も早い持ち主（集合が空でないとき）。 *)
Earliest(S, order) == CHOOSE x \in S : \A y \in S : order[x] <= order[y]

(* 持ち主の集合が一致する（lookup の email）。 *)
OwnersAgree == COwners = refOwners

(* 作成順が一致する: C版の記録の順番で並べても、参照の作成順と同じ。 *)
OrderAgrees ==
  \A x, y \in COwners : (cRec[x] # 0 /\ cRec[y] # 0) => ((cRec[x] < cRec[y]) = (created[x] < created[y]))

(* いまの持ち主が一致する（createAuthUri など、1人を引く経路）。 *)
ActiveAgrees == (IF cActive # None /\ live[cActive] /\ has[cActive] THEN cActive ELSE None) = refActive

(* パスワードのサインインが着く先が一致する。 *)
RefPasswordOwner ==
  IF refActive = None THEN None
  ELSE LET withPw == {x \in refOwners : pw[x]} IN IF withPw = {} THEN refActive ELSE Earliest(withPw, created)

CPasswordOwner ==
  IF cActive = None THEN None
  ELSE LET withPw == {x \in COwners : pw[x]}
           ranked == [x \in Uids |-> IF cRec[x] # 0 THEN cRec[x] ELSE MaxSeq + 1]
       IN IF withPw = {} THEN cActive ELSE Earliest(withPw, ranked)

PasswordOwnerAgrees == CPasswordOwner = RefPasswordOwner

(* 「使われているか」の判定が一致する（EMAIL_EXISTS）。 *)
TakenAgrees == \A u \in Uids : CTaken(u) = RefTaken(u)
=============================================================================
