------------------------- MODULE ApprovalLifecycle -------------------------
EXTENDS Naturals, Sequences

CONSTANTS W1, W2,
          T1, T2, S1, S2, A1, A2,
          RGood, RBadTask, RBadSession, RBadAction,
          NoOwner, NoReq

Workers == {W1, W2}
Requests == {RGood, RBadTask, RBadSession, RBadAction}
Phases == {"Active", "Reserved", "Consumed", "Revoked", "Unknown"}

ReqTask(r) == CASE r = RBadTask -> T2 [] OTHER -> T1
ReqSession(r) == CASE r = RBadSession -> S2 [] OTHER -> S1
ReqAction(r) == CASE r = RBadAction -> A2 [] OTHER -> A1

GrantEpoch == 1

VARIABLES taskActive, currentEpoch, phase, owner, reservedReq,
          effected, effects, audit

vars == <<taskActive, currentEpoch, phase, owner, reservedReq,
          effected, effects, audit>>

Matches(r) ==
    /\ ReqTask(r) = T1
    /\ ReqSession(r) = S1
    /\ ReqAction(r) = A1
    /\ currentEpoch = GrantEpoch

Init ==
    /\ taskActive = TRUE
    /\ currentEpoch = 1
    /\ phase = "Active"
    /\ owner = NoOwner
    /\ reservedReq = NoReq
    /\ effected = FALSE
    /\ effects = <<>>
    /\ audit = <<>>

Reserve(w, r) ==
    /\ w \in Workers
    /\ r \in Requests
    /\ taskActive
    /\ phase = "Active"
    /\ Matches(r)
    /\ phase' = "Reserved"
    /\ owner' = w
    /\ reservedReq' = r
    /\ effected' = FALSE
    /\ UNCHANGED <<taskActive, currentEpoch, effects, audit>>

Execute(w) ==
    /\ phase = "Reserved"
    /\ owner = w
    /\ taskActive
    /\ ~effected
    /\ effected' = TRUE
    /\ effects' = Append(effects,
          [worker |-> w, req |-> reservedReq, epoch |-> currentEpoch])
    /\ UNCHANGED <<taskActive, currentEpoch, phase, owner,
                    reservedReq, audit>>

Commit(w) ==
    /\ phase = "Reserved"
    /\ owner = w
    /\ effected
    /\ phase' = "Consumed"
    /\ owner' = NoOwner
    /\ reservedReq' = NoReq
    /\ effected' = FALSE
    /\ audit' = Append(audit, effects[Len(effects)])
    /\ UNCHANGED <<taskActive, currentEpoch, effects>>

Abort ==
    /\ phase = "Reserved"
    /\ ~effected
    /\ phase' = "Active"
    /\ owner' = NoOwner
    /\ reservedReq' = NoReq
    /\ effected' = FALSE
    /\ UNCHANGED <<taskActive, currentEpoch, effects, audit>>

Revoke ==
    /\ phase \in {"Active", "Reserved"}
    /\ phase' = IF phase = "Reserved" /\ effected
                 THEN "Unknown" ELSE "Revoked"
    /\ owner' = NoOwner
    /\ reservedReq' = NoReq
    /\ effected' = FALSE
    /\ UNCHANGED <<taskActive, currentEpoch, effects, audit>>

Crash ==
    /\ phase = "Reserved"
    /\ phase' = IF effected THEN "Unknown" ELSE "Active"
    /\ owner' = NoOwner
    /\ reservedReq' = NoReq
    /\ effected' = FALSE
    /\ UNCHANGED <<taskActive, currentEpoch, effects, audit>>

EndTask ==
    /\ taskActive
    /\ currentEpoch = 1
    /\ taskActive' = FALSE
    /\ currentEpoch' = 2
    /\ phase' = CASE phase = "Reserved" /\ effected -> "Unknown"
                   [] phase \in {"Active", "Reserved"} -> "Revoked"
                   [] OTHER -> phase
    /\ owner' = NoOwner
    /\ reservedReq' = NoReq
    /\ effected' = FALSE
    /\ UNCHANGED <<effects, audit>>

RestartTask ==
    /\ ~taskActive
    /\ taskActive' = TRUE
    /\ UNCHANGED <<currentEpoch, phase, owner, reservedReq,
                    effected, effects, audit>>

RestoreOldSnapshot ==
    /\ taskActive
    /\ currentEpoch = 2
    /\ phase # "Active"
    /\ phase' = "Active"
    /\ owner' = NoOwner
    /\ reservedReq' = NoReq
    /\ effected' = FALSE
    /\ UNCHANGED <<taskActive, currentEpoch, effects, audit>>

Next ==
    \/ \E w \in Workers, r \in Requests : Reserve(w, r)
    \/ \E w \in Workers : Execute(w) \/ Commit(w)
    \/ Abort
    \/ Revoke
    \/ Crash
    \/ EndTask
    \/ RestartTask
    \/ RestoreOldSnapshot

TypeOK ==
    /\ taskActive \in BOOLEAN
    /\ currentEpoch \in {1, 2}
    /\ phase \in Phases
    /\ owner \in Workers \cup {NoOwner}
    /\ reservedReq \in Requests \cup {NoReq}
    /\ effected \in BOOLEAN
    /\ effects \in Seq([worker : Workers, req : Requests, epoch : {1, 2}])
    /\ audit \in Seq([worker : Workers, req : Requests, epoch : {1, 2}])

AtMostOnce == Len(effects) <= 1

ScopeConfinement ==
    \A i \in 1..Len(effects) :
        /\ ReqTask(effects[i].req) = T1
        /\ ReqSession(effects[i].req) = S1
        /\ ReqAction(effects[i].req) = A1
        /\ effects[i].epoch = GrantEpoch

AuditAgreement ==
    /\ Len(audit) <= Len(effects)
    /\ \A i \in 1..Len(audit) : audit[i] = effects[i]
    /\ phase = "Consumed" => Len(audit) = 1

Spec == Init /\ [][Next]_vars

=============================================================================

