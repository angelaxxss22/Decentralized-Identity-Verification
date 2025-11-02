;; Decentralized Identity - Credential Manager
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))

(define-data-var credential-counter uint u0)
(define-data-var claim-counter uint u0)

;; Credentials
(define-map credentials
  uint
  {
    subject: principal,
    issuer: principal,
    credential-type: (string-ascii 50),
    issued-at: uint,
    expires-at: uint,
    is-revoked: bool,
    claim-hash: (string-ascii 64)
  }
)

;; Identity claims
(define-map claims
  uint
  {
    owner: principal,
    claim-type: (string-ascii 50),
    claim-data: (string-ascii 200),
    verified: bool,
    verifier: (optional principal)
  }
)

;; Issuers
(define-map authorized-issuers
  principal
  {
    issuer-name: (string-ascii 100),
    is-active: bool
  }
)

;; Attestations
(define-map attestations
  { credential-id: uint, attester: principal }
  {
    attested-at: uint,
    attestation-data: (string-ascii 200)
  }
)

(define-private (increment-credential-counter)
  (let ((current (var-get credential-counter)))
    (var-set credential-counter (+ current u1))
    current
  )
)

(define-private (increment-claim-counter)
  (let ((current (var-get claim-counter)))
    (var-set claim-counter (+ current u1))
    current
  )
)

;; Register issuer
(define-public (register-issuer (issuer principal) (issuer-name (string-ascii 100)))
  (if (not (is-eq tx-sender contract-owner))
    err-owner-only
    (begin
      (map-set authorized-issuers issuer {
        issuer-name: issuer-name,
        is-active: true
      })
      (ok true)
    )
  )
)

;; Issue credential
(define-public (issue-credential (subject principal) (credential-type (string-ascii 50)) (expires-at uint) (claim-hash (string-ascii 64)))
  (let ((cred-id (increment-credential-counter)))
    (begin
      (map-set credentials cred-id {
        subject: subject,
        issuer: tx-sender,
        credential-type: credential-type,
        issued-at: stacks-block-height,
        expires-at: expires-at,
        is-revoked: false,
        claim-hash: claim-hash
      })
      (ok cred-id)
    )
  )
)

;; Create claim
(define-public (create-claim (claim-type (string-ascii 50)) (claim-data (string-ascii 200)))
  (let ((claim-id (increment-claim-counter)))
    (begin
      (map-set claims claim-id {
        owner: tx-sender,
        claim-type: claim-type,
        claim-data: claim-data,
        verified: false,
        verifier: none
      })
      (ok claim-id)
    )
  )
)

;; Verify claim
(define-public (verify-claim (claim-id uint))
  (match (map-get? claims claim-id)
    claim (begin
      (map-set claims claim-id
        (merge claim {
          verified: true,
          verifier: (some tx-sender)
        })
      )
      (ok true)
    )
    err-not-found
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-id uint))
  (match (map-get? credentials credential-id)
    cred (if (is-eq tx-sender (get issuer cred))
      (begin
        (map-set credentials credential-id
          (merge cred { is-revoked: true })
        )
        (ok true)
      )
      err-unauthorized
    )
    err-not-found
  )
)

;; Attest credential
(define-public (attest-credential (credential-id uint) (attestation-data (string-ascii 200)))
  (begin
    (map-set attestations
      { credential-id: credential-id, attester: tx-sender }
      {
        attested-at: stacks-block-height,
        attestation-data: attestation-data
      }
    )
    (ok true)
  )
)

;; Read-only functions
(define-read-only (get-credential (credential-id uint))
  (ok (map-get? credentials credential-id))
)

(define-read-only (get-claim (claim-id uint))
  (ok (map-get? claims claim-id))
)

(define-read-only (verify-credential (credential-id uint))
  (match (map-get? credentials credential-id)
    cred (ok {
      is-valid: (and (not (get is-revoked cred)) (< stacks-block-height (get expires-at cred))),
      issuer: (get issuer cred),
      subject: (get subject cred)
    })
    err-not-found
  )
)

(define-read-only (get-attestation (credential-id uint) (attester principal))
  (ok (map-get? attestations { credential-id: credential-id, attester: attester }))
)

(define-read-only (get-credential-counter)
  (ok (var-get credential-counter))
)

(define-read-only (get-claim-counter)
  (ok (var-get claim-counter))
)
