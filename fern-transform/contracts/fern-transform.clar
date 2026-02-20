;; Fern Transform - Privacy-Preserving Professional Identity Verification
;; Clarity Version: 2
;; Epoch: 2.1

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED       (err u100))
(define-constant ERR-ALREADY-EXISTS       (err u101))
(define-constant ERR-NOT-FOUND            (err u102))
(define-constant ERR-INSUFFICIENT-STAKE   (err u103))
(define-constant ERR-INVALID-STATUS       (err u104))
(define-constant ERR-SELF-ATTEST          (err u105))

;; Minimum STX a verifier must stake when attesting a credential (in microSTX)
(define-constant MIN-STAKE-AMOUNT u1000000)

;; Credential status codes
(define-constant STATUS-PENDING   u0)
(define-constant STATUS-VERIFIED  u1)
(define-constant STATUS-DISPUTED  u2)
(define-constant STATUS-REVOKED   u3)

;; ============================================================
;; Data Maps and Variables
;; ============================================================

;; Global counters
(define-data-var next-anchor-id     uint u1)
(define-data-var next-credential-id uint u1)
(define-data-var next-attestation-id uint u1)

;; Identity Anchor: the root professional identity
;; anchor-id -> { owner, merkle-root, context-label, active }
(define-map identity-anchors
  { anchor-id: uint }
  {
    owner:        principal,
    merkle-root:  (buff 32),   ;; Merkle root of all credential leaves
    context-label: (string-ascii 64), ;; e.g. "freelance", "academic", "hiring"
    active:       bool
  }
)

;; Reverse index: principal -> list of anchor ids (stored individually)
;; principal -> anchor-id -> bool
(define-map principal-anchors
  { owner: principal, anchor-id: uint }
  { exists: bool }
)

;; Credential Fern: a single verifiable credential leaf
;; credential-id -> { anchor-id, commitment, category, status, created-at }
(define-map credential-ferns
  { credential-id: uint }
  {
    anchor-id:   uint,
    commitment:  (buff 32),        ;; sha256 hash of (credential-data || blinding-factor)
    category:    (string-ascii 32), ;; e.g. "skill", "degree", "license"
    status:      uint,
    created-at:  uint              ;; block height
  }
)

;; Reputation Spore: a staked verifier attestation on a credential
;; attestation-id -> { credential-id, verifier, stake, status, created-at }
(define-map reputation-spores
  { attestation-id: uint }
  {
    credential-id: uint,
    verifier:      principal,
    stake:         uint,           ;; microSTX locked
    status:        uint,           ;; STATUS-PENDING / STATUS-VERIFIED / STATUS-DISPUTED / STATUS-REVOKED
    created-at:    uint
  }
)

;; Track total staked per credential for quick reads
(define-map credential-stake-total
  { credential-id: uint }
  { total-stake: uint }
)

;; Dispute records
;; credential-id -> { challenger, reason-hash, resolved }
(define-map disputes
  { credential-id: uint }
  {
    challenger:   principal,
    reason-hash:  (buff 32),
    resolved:     bool
  }
)

;; ============================================================
;; Private Helpers
;; ============================================================

(define-private (get-and-increment-anchor-id)
  (let ((current (var-get next-anchor-id)))
    (var-set next-anchor-id (+ current u1))
    current
  )
)

(define-private (get-and-increment-credential-id)
  (let ((current (var-get next-credential-id)))
    (var-set next-credential-id (+ current u1))
    current
  )
)

(define-private (get-and-increment-attestation-id)
  (let ((current (var-get next-attestation-id)))
    (var-set next-attestation-id (+ current u1))
    current
  )
)

;; ============================================================
;; Identity Anchor Functions
;; ============================================================

;; Register a new Identity Anchor (contextual professional identity)
(define-public (register-anchor
    (merkle-root   (buff 32))
    (context-label (string-ascii 64))
  )
  (let (
    (anchor-id (get-and-increment-anchor-id))
  )
    (map-insert identity-anchors
      { anchor-id: anchor-id }
      {
        owner:         tx-sender,
        merkle-root:   merkle-root,
        context-label: context-label,
        active:        true
      }
    )
    (map-insert principal-anchors
      { owner: tx-sender, anchor-id: anchor-id }
      { exists: true }
    )
    (ok anchor-id)
  )
)

;; Update the Merkle root of an anchor (e.g. after adding a new credential leaf)
(define-public (update-anchor-merkle-root
    (anchor-id   uint)
    (new-root    (buff 32))
  )
  (let (
    (anchor (unwrap! (map-get? identity-anchors { anchor-id: anchor-id }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq (get owner anchor) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (get active anchor) ERR-INVALID-STATUS)
    (map-set identity-anchors
      { anchor-id: anchor-id }
      (merge anchor { merkle-root: new-root })
    )
    (ok true)
  )
)

;; Deactivate an anchor
(define-public (deactivate-anchor (anchor-id uint))
  (let (
    (anchor (unwrap! (map-get? identity-anchors { anchor-id: anchor-id }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq (get owner anchor) tx-sender) ERR-NOT-AUTHORIZED)
    (map-set identity-anchors
      { anchor-id: anchor-id }
      (merge anchor { active: false })
    )
    (ok true)
  )
)

;; ============================================================
;; Credential Fern Functions
;; ============================================================

;; Add a credential commitment to an anchor
(define-public (add-credential
    (anchor-id  uint)
    (commitment (buff 32))
    (category   (string-ascii 32))
  )
  (let (
    (anchor        (unwrap! (map-get? identity-anchors { anchor-id: anchor-id }) ERR-NOT-FOUND))
    (credential-id (get-and-increment-credential-id))
  )
    (asserts! (is-eq (get owner anchor) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (get active anchor) ERR-INVALID-STATUS)
    (map-insert credential-ferns
      { credential-id: credential-id }
      {
        anchor-id:  anchor-id,
        commitment: commitment,
        category:   category,
        status:     STATUS-PENDING,
        created-at: block-height
      }
    )
    ;; Initialize stake tracker
    (map-insert credential-stake-total
      { credential-id: credential-id }
      { total-stake: u0 }
    )
    (ok credential-id)
  )
)

;; Revoke a credential (owner only)
(define-public (revoke-credential (credential-id uint))
  (let (
    (cred   (unwrap! (map-get? credential-ferns { credential-id: credential-id }) ERR-NOT-FOUND))
    (anchor (unwrap! (map-get? identity-anchors { anchor-id: (get anchor-id cred) }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq (get owner anchor) tx-sender) ERR-NOT-AUTHORIZED)
    (map-set credential-ferns
      { credential-id: credential-id }
      (merge cred { status: STATUS-REVOKED })
    )
    (ok true)
  )
)

;; ============================================================
;; Reputation Spore (Staked Attestation) Functions
;; ============================================================

;; Verifier stakes STX to attest a credential
(define-public (attest-credential (credential-id uint) (stake-amount uint))
  (let (
    (cred           (unwrap! (map-get? credential-ferns { credential-id: credential-id }) ERR-NOT-FOUND))
    (anchor         (unwrap! (map-get? identity-anchors { anchor-id: (get anchor-id cred) }) ERR-NOT-FOUND))
    (stake-tracker  (unwrap! (map-get? credential-stake-total { credential-id: credential-id }) ERR-NOT-FOUND))
    (attestation-id (get-and-increment-attestation-id))
  )
    ;; Verifier cannot be the credential owner
    (asserts! (not (is-eq (get owner anchor) tx-sender)) ERR-SELF-ATTEST)
    ;; Credential must be pending or verified (not revoked/disputed)
    (asserts! (or (is-eq (get status cred) STATUS-PENDING)
                  (is-eq (get status cred) STATUS-VERIFIED)) ERR-INVALID-STATUS)
    ;; Enforce minimum stake
    (asserts! (>= stake-amount MIN-STAKE-AMOUNT) ERR-INSUFFICIENT-STAKE)
    ;; Transfer STX from verifier to contract
    (try! (stx-transfer? stake-amount tx-sender (as-contract tx-sender)))
    ;; Record attestation
    (map-insert reputation-spores
      { attestation-id: attestation-id }
      {
        credential-id: credential-id,
        verifier:      tx-sender,
        stake:         stake-amount,
        status:        STATUS-VERIFIED,
        created-at:    block-height
      }
    )
    ;; Update credential status to verified
    (map-set credential-ferns
      { credential-id: credential-id }
      (merge cred { status: STATUS-VERIFIED })
    )
    ;; Accumulate stake total
    (map-set credential-stake-total
      { credential-id: credential-id }
      { total-stake: (+ (get total-stake stake-tracker) stake-amount) }
    )
    (ok attestation-id)
  )
)

;; Verifier withdraws stake after voluntary revocation of their attestation
(define-public (withdraw-attestation (attestation-id uint))
  (let (
    (spore (unwrap! (map-get? reputation-spores { attestation-id: attestation-id }) ERR-NOT-FOUND))
    (cred  (unwrap! (map-get? credential-ferns { credential-id: (get credential-id spore) }) ERR-NOT-FOUND))
    (stake-tracker (unwrap! (map-get? credential-stake-total { credential-id: (get credential-id spore) }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq (get verifier spore) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status spore) STATUS-VERIFIED) ERR-INVALID-STATUS)
    ;; Return stake to verifier
    (try! (as-contract (stx-transfer? (get stake spore) tx-sender (get verifier spore))))
    ;; Mark attestation revoked
    (map-set reputation-spores
      { attestation-id: attestation-id }
      (merge spore { status: STATUS-REVOKED, stake: u0 })
    )
    ;; Reduce stake total
    (map-set credential-stake-total
      { credential-id: (get credential-id spore) }
      { total-stake: (- (get total-stake stake-tracker) (get stake spore)) }
    )
    (ok true)
  )
)

;; ============================================================
;; Dispute Resolution
;; ============================================================

;; Any principal may open a dispute on a verified credential
(define-public (open-dispute (credential-id uint) (reason-hash (buff 32)))
  (let (
    (cred (unwrap! (map-get? credential-ferns { credential-id: credential-id }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq (get status cred) STATUS-VERIFIED) ERR-INVALID-STATUS)
    ;; Only one active dispute at a time
    (asserts! (is-none (map-get? disputes { credential-id: credential-id })) ERR-ALREADY-EXISTS)
    (map-insert disputes
      { credential-id: credential-id }
      {
        challenger:  tx-sender,
        reason-hash: reason-hash,
        resolved:    false
      }
    )
    (map-set credential-ferns
      { credential-id: credential-id }
      (merge cred { status: STATUS-DISPUTED })
    )
    (ok true)
  )
)

;; Contract owner resolves a dispute: upheld = true slashes verifiers, false = credential re-verified
(define-public (resolve-dispute (credential-id uint) (upheld bool))
  (let (
    (cred    (unwrap! (map-get? credential-ferns { credential-id: credential-id }) ERR-NOT-FOUND))
    (dispute (unwrap! (map-get? disputes { credential-id: credential-id }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status cred) STATUS-DISPUTED) ERR-INVALID-STATUS)
    (asserts! (not (get resolved dispute)) ERR-INVALID-STATUS)
    ;; Update credential status
    (map-set credential-ferns
      { credential-id: credential-id }
      (merge cred { status: (if upheld STATUS-REVOKED STATUS-VERIFIED) })
    )
    ;; Mark dispute resolved
    (map-set disputes
      { credential-id: credential-id }
      (merge dispute { resolved: true })
    )
    ;; Note: stake slashing for upheld disputes and redistribution would
    ;; require iterating attestations, which is handled off-chain via
    ;; indexed events in a production implementation.
    (ok upheld)
  )
)

;; ============================================================
;; Read-Only Functions
;; ============================================================

(define-read-only (get-anchor (anchor-id uint))
  (map-get? identity-anchors { anchor-id: anchor-id })
)

(define-read-only (get-credential (credential-id uint))
  (map-get? credential-ferns { credential-id: credential-id })
)

(define-read-only (get-attestation (attestation-id uint))
  (map-get? reputation-spores { attestation-id: attestation-id })
)

(define-read-only (get-credential-stake (credential-id uint))
  (map-get? credential-stake-total { credential-id: credential-id })
)

(define-read-only (get-dispute (credential-id uint))
  (map-get? disputes { credential-id: credential-id })
)

(define-read-only (is-anchor-owner (anchor-id uint) (who principal))
  (match (map-get? identity-anchors { anchor-id: anchor-id })
    anchor (is-eq (get owner anchor) who)
    false
  )
)

(define-read-only (credential-is-verified (credential-id uint))
  (match (map-get? credential-ferns { credential-id: credential-id })
    cred (is-eq (get status cred) STATUS-VERIFIED)
    false
  )
)
