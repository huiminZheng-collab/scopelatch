------------------------- MODULE BudgetedLifecycle -------------------------
EXTENDS FiniteSets, Naturals, Sequences

CONSTANTS W1, W2, P1, P2, AllowUnsafeRetry,
          T1, T2, S1, S2, A1, A2,
          RGood, RBadTask, RBadSession, RBadAction,
          NoPermit, NoReq

Workers == {W1, W2}
Permits == {P1, P2}
Requests == {RGood, RBadTask, RBadSession, RBadAction}
WorkerStates == {"Idle", "Reserved", "Effected", "Unknown"}

ReqTask(r) == CASE r = RBadTask -> T2 [] OTHER -> T1
ReqSession(r) == CASE r = RBadSession -> S2 [] OTHER -> S1
ReqAction(r) == CASE r = RBadAction -> A2 [] OTHER -> A1

Matches(r) ==
    /\ ReqTask(r) = T1
    /\ ReqSession(r) = S1
    /\ ReqAction(r) = A1

VARIABLES revoked, available, workerState, permitOf, requestOf,
          effected, committed, abandoned, effects, audit

vars == <<revoked, available, workerState, permitOf, requestOf,
          effected, committed, abandoned, effects, audit>>

Init ==
    /\ revoked = FALSE
    /\ available = Permits
    /\ workerState = [w \in Workers |-> "Idle"]
    /\ permitOf = [w \in Workers |-> NoPermit]
    /\ requestOf = [w \in Workers |-> NoReq]
    /\ effected = {}
    /\ committed = {}
    /\ abandoned = {}
    /\ effects = <<>>
    /\ audit = <<>>

Reserve(w, r, p) ==
    /\ w \in Workers
    /\ r \in Requests
    /\ p \in Permits
    /\ ~revoked
    /\ workerState[w] = "Idle"
    /\ p \in available
    /\ Matches(r)
    /\ available' = available \ {p}
    /\ workerState' = [workerState EXCEPT ![w] = "Reserved"]
    /\ permitOf' = [permitOf EXCEPT ![w] = p]
    /\ requestOf' = [requestOf EXCEPT ![w] = r]
    /\ UNCHANGED <<revoked, effected, committed, abandoned,
                    effects, audit>>

Execute(w) ==
    /\ w \in Workers
    /\ workerState[w] = "Reserved"
    /\ permitOf[w] \in Permits
    /\ \/ permitOf[w] \notin effected
       \/ AllowUnsafeRetry
    /\ workerState' = [workerState EXCEPT ![w] = "Effected"]
    /\ effected' = effected \cup {permitOf[w]}
    /\ effects' = Append(effects,
          [permit |-> permitOf[w], worker |-> w, req |-> requestOf[w]])
    /\ UNCHANGED <<revoked, available, permitOf, requestOf,
                    committed, abandoned, audit>>

Commit(w) ==
    /\ w \in Workers
    /\ workerState[w] = "Effected"
    /\ permitOf[w] \in effected
    /\ permitOf[w] \notin committed
    /\ workerState' = [workerState EXCEPT ![w] = "Idle"]
    /\ committed' = committed \cup {permitOf[w]}
    /\ permitOf' = [permitOf EXCEPT ![w] = NoPermit]
    /\ requestOf' = [requestOf EXCEPT ![w] = NoReq]
    /\ audit' = Append(audit,
          [permit |-> permitOf[w], worker |-> w, req |-> requestOf[w]])
    /\ UNCHANGED <<revoked, available, effected, abandoned, effects>>

AbortBeforeEffect(w) ==
    /\ w \in Workers
    /\ workerState[w] = "Reserved"
    /\ workerState' = [workerState EXCEPT ![w] = "Idle"]
    /\ available' = IF revoked
                     THEN available
                     ELSE available \cup {permitOf[w]}
    /\ abandoned' = IF revoked
                     THEN abandoned \cup {permitOf[w]}
                     ELSE abandoned
    /\ permitOf' = [permitOf EXCEPT ![w] = NoPermit]
    /\ requestOf' = [requestOf EXCEPT ![w] = NoReq]
    /\ UNCHANGED <<revoked, effected, committed, effects, audit>>

CrashAfterEffect(w) ==
    /\ w \in Workers
    /\ workerState[w] = "Effected"
    /\ workerState' = [workerState EXCEPT ![w] = "Unknown"]
    /\ UNCHANGED <<revoked, available, permitOf, requestOf,
                    effected, committed, abandoned, effects, audit>>

ResolveUnknownCommitted(w) ==
    /\ w \in Workers
    /\ workerState[w] = "Unknown"
    /\ permitOf[w] \in effected
    /\ permitOf[w] \notin committed
    /\ workerState' = [workerState EXCEPT ![w] = "Idle"]
    /\ committed' = committed \cup {permitOf[w]}
    /\ permitOf' = [permitOf EXCEPT ![w] = NoPermit]
    /\ requestOf' = [requestOf EXCEPT ![w] = NoReq]
    /\ audit' = Append(audit,
          [permit |-> permitOf[w], worker |-> w, req |-> requestOf[w]])
    /\ UNCHANGED <<revoked, available, effected, abandoned, effects>>

ResolveUnknownFailed(w) ==
    /\ w \in Workers
    /\ workerState[w] = "Unknown"
    /\ workerState' = [workerState EXCEPT ![w] = "Idle"]
    /\ abandoned' = abandoned \cup {permitOf[w]}
    /\ permitOf' = [permitOf EXCEPT ![w] = NoPermit]
    /\ requestOf' = [requestOf EXCEPT ![w] = NoReq]
    /\ UNCHANGED <<revoked, available, effected, committed,
                    effects, audit>>

UnsafeRetryUnknown(w) ==
    /\ AllowUnsafeRetry
    /\ w \in Workers
    /\ workerState[w] = "Unknown"
    /\ workerState' = [workerState EXCEPT ![w] = "Reserved"]
    /\ UNCHANGED <<revoked, available, permitOf, requestOf,
                    effected, committed, abandoned, effects, audit>>

Revoke ==
    /\ ~revoked
    /\ revoked' = TRUE
    /\ UNCHANGED <<available, workerState, permitOf, requestOf,
                    effected, committed, abandoned, effects, audit>>

Next ==
    \/ \E w \in Workers, r \in Requests, p \in Permits : Reserve(w, r, p)
    \/ \E w \in Workers :
           \/ Execute(w)
           \/ Commit(w)
           \/ AbortBeforeEffect(w)
           \/ CrashAfterEffect(w)
           \/ ResolveUnknownCommitted(w)
           \/ ResolveUnknownFailed(w)
           \/ UnsafeRetryUnknown(w)
    \/ Revoke

NonIdleWorkers == {w \in Workers : workerState[w] # "Idle"}
EffectWorkers ==
    {w \in Workers : workerState[w] \in {"Effected", "Unknown"}}
EffectHeldPermits == {permitOf[w] : w \in EffectWorkers}
TerminalPermits == committed \cup abandoned

TypeOK ==
    /\ AllowUnsafeRetry \in BOOLEAN
    /\ revoked \in BOOLEAN
    /\ available \subseteq Permits
    /\ workerState \in [Workers -> WorkerStates]
    /\ permitOf \in [Workers -> Permits \cup {NoPermit}]
    /\ requestOf \in [Workers -> Requests \cup {NoReq}]
    /\ effected \subseteq Permits
    /\ committed \subseteq Permits
    /\ abandoned \subseteq Permits
    /\ effects \in Seq([permit : Permits, worker : Workers, req : Requests])
    /\ audit \in Seq([permit : Permits, worker : Workers, req : Requests])
    /\ \A w \in Workers :
           (workerState[w] = "Idle")
             <=> (permitOf[w] = NoPermit /\ requestOf[w] = NoReq)

PermitAccounting ==
    /\ available \cap TerminalPermits = {}
    /\ committed \cap abandoned = {}
    /\ \A w \in NonIdleWorkers :
           /\ permitOf[w] \in Permits
           /\ permitOf[w] \notin available \cup TerminalPermits
    /\ \A w1, w2 \in NonIdleWorkers :
           permitOf[w1] = permitOf[w2] => w1 = w2
    /\ \A p \in Permits :
           \/ p \in available
           \/ p \in TerminalPermits
           \/ \E w \in NonIdleWorkers : permitOf[w] = p

EffectAccounting ==
    /\ committed \subseteq effected
    /\ EffectHeldPermits \subseteq effected
    /\ effected \subseteq committed \cup abandoned \cup EffectHeldPermits
    /\ Len(effects) = Cardinality(effected)
    /\ \A i \in 1..Len(effects) : effects[i].permit \in effected
    /\ \A i, j \in 1..Len(effects) :
           effects[i].permit = effects[j].permit => i = j
    /\ \A p \in effected :
           \E i \in 1..Len(effects) : effects[i].permit = p

AuditAgreement ==
    /\ Len(audit) = Cardinality(committed)
    /\ \A i \in 1..Len(audit) : audit[i].permit \in committed
    /\ \A i, j \in 1..Len(audit) :
           audit[i].permit = audit[j].permit => i = j
    /\ \A p \in committed :
           \E i \in 1..Len(audit) : audit[i].permit = p

BudgetSafety == Len(effects) <= Cardinality(Permits)

ScopeConfinement ==
    \A i \in 1..Len(effects) :
        /\ ReqTask(effects[i].req) = T1
        /\ ReqSession(effects[i].req) = S1
        /\ ReqAction(effects[i].req) = A1

UnknownIsQuarantined ==
    \A w \in Workers :
        workerState[w] = "Unknown" =>
          /\ permitOf[w] \in effected
          /\ permitOf[w] \notin available

Spec == Init /\ [][Next]_vars

=============================================================================
