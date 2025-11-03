;; badge-router
;; Routing and orchestration contract for badge interactions

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-invalid-badge (err u102))
(define-constant err-already-issued (err u103))
(define-constant err-not-found (err u104))
(define-constant err-revoked (err u105))
(define-constant err-expired (err u106))
(define-constant err-invalid-issuer (err u107))

;; Data Variables
(define-data-var contract-admin principal contract-owner)
(define-data-var badge-counter uint u0)
(define-data-var privacy-enabled bool true)

;; Data Maps
(define-map authorized-issuers principal bool)

(define-map badge-types
  (string-ascii 50)
  {
    issuer: principal,
    verifiable: bool,
    revocable: bool,
    expires: bool,
    validity-period: uint,
    metadata-uri: (string-ascii 256),
    active: bool
  }
)

(define-map badges
  { badge-id: uint }
  {
    holder: principal,
    badge-type: (string-ascii 50),
    issued-at: uint,
    expires-at: (optional uint),
    revoked: bool,
    revoked-at: (optional uint),
    privacy-hash: (buff 32),
    verifiable-claim: (optional (buff 64))
  }
)

(define-map holder-badges
  { holder: principal, index: uint }
  uint
)

(define-map holder-badge-count principal uint)

(define-map badge-verifications
  { badge-id: uint, verifier: principal }
  {
    verified: bool,
    timestamp: uint,
    notes: (string-ascii 100)
  }
)

(define-map issuer-statistics
  principal
  {
    total-issued: uint,
    total-revoked: uint,
    active-badges: uint
  }
)

;; Authorization Functions
(define-private (is-contract-admin (caller principal))
  (is-eq caller (var-get contract-admin))
)

(define-private (is-authorized-issuer (caller principal))
  (default-to false (map-get? authorized-issuers caller))
)

(define-private (is-badge-valid (badge-id uint))
  (match (map-get? badges { badge-id: badge-id })
    badge
      (and
        (not (get revoked badge))
        (match (get expires-at badge)
          exp (< stacks-block-height exp)
          true
        )
      )
    false
  )
)

;; Admin Functions
(define-public (set-contract-admin (new-admin principal))
  (begin
    (asserts! (is-contract-admin tx-sender) err-owner-only)
    (ok (var-set contract-admin new-admin))
  )
)

(define-public (add-authorized-issuer (issuer principal))
  (begin
    (asserts! (is-contract-admin tx-sender) err-owner-only)
    (map-set authorized-issuers issuer true)
    (ok true)
  )
)

(define-public (remove-authorized-issuer (issuer principal))
  (begin
    (asserts! (is-contract-admin tx-sender) err-owner-only)
    (map-delete authorized-issuers issuer)
    (ok true)
  )
)

(define-public (toggle-privacy (enabled bool))
  (begin
    (asserts! (is-contract-admin tx-sender) err-owner-only)
    (ok (var-set privacy-enabled enabled))
  )
)

(define-public (register-badge-type
  (type-name (string-ascii 50))
  (verifiable bool)
  (revocable bool)
  (expires bool)
  (validity-period uint)
  (metadata-uri (string-ascii 256))
)
  (begin
    (asserts! (is-authorized-issuer tx-sender) err-not-authorized)
    (map-set badge-types type-name {
      issuer: tx-sender,
      verifiable: verifiable,
      revocable: revocable,
      expires: expires,
      validity-period: validity-period,
      metadata-uri: metadata-uri,
      active: true
    })
    (ok true)
  )
)

;; Core Badge Functions
(define-public (issue-badge
  (holder principal)
  (badge-type (string-ascii 50))
  (privacy-hash (buff 32))
  (verifiable-claim (optional (buff 64)))
)
  (let
    (
      (issuer tx-sender)
      (type-info (unwrap! (map-get? badge-types badge-type) err-invalid-badge))
      (badge-id (+ (var-get badge-counter) u1))
      (current-block stacks-block-height)
      (expires-at
        (if (get expires type-info)
          (some (+ current-block (get validity-period type-info)))
          none
        )
      )
    )
    (asserts! (is-authorized-issuer issuer) err-not-authorized)
    (asserts! (is-eq issuer (get issuer type-info)) err-invalid-issuer)
    (asserts! (get active type-info) err-invalid-badge)
    
    ;; Issue badge
    (map-set badges
      { badge-id: badge-id }
      {
        holder: holder,
        badge-type: badge-type,
        issued-at: current-block,
        expires-at: expires-at,
        revoked: false,
        revoked-at: none,
        privacy-hash: privacy-hash,
        verifiable-claim: verifiable-claim
      }
    )
    
    ;; Update holder index
    (let
      (
        (holder-count (default-to u0 (map-get? holder-badge-count holder)))
      )
      (map-set holder-badges
        { holder: holder, index: holder-count }
        badge-id
      )
      (map-set holder-badge-count holder (+ holder-count u1))
    )
    
    ;; Update issuer statistics
    (let
      (
        (stats (default-to
          { total-issued: u0, total-revoked: u0, active-badges: u0 }
          (map-get? issuer-statistics issuer)
        ))
      )
      (map-set issuer-statistics issuer {
        total-issued: (+ (get total-issued stats) u1),
        total-revoked: (get total-revoked stats),
        active-badges: (+ (get active-badges stats) u1)
      })
    )
    
    (var-set badge-counter badge-id)
    (ok badge-id)
  )
)

(define-public (revoke-badge (badge-id uint) (reason (string-ascii 100)))
  (let
    (
      (badge (unwrap! (map-get? badges { badge-id: badge-id }) err-not-found))
      (type-info (unwrap! (map-get? badge-types (get badge-type badge)) err-invalid-badge))
    )
    (asserts! (is-eq tx-sender (get issuer type-info)) err-not-authorized)
    (asserts! (get revocable type-info) err-invalid-badge)
    (asserts! (not (get revoked badge)) err-revoked)
    
    (map-set badges
      { badge-id: badge-id }
      (merge badge {
        revoked: true,
        revoked-at: (some stacks-block-height)
      })
    )
    
    ;; Update issuer statistics
    (let
      (
        (stats (unwrap! (map-get? issuer-statistics tx-sender) err-invalid-issuer))
      )
      (map-set issuer-statistics tx-sender {
        total-issued: (get total-issued stats),
        total-revoked: (+ (get total-revoked stats) u1),
        active-badges: (- (get active-badges stats) u1)
      })
    )
    
    (ok true)
  )
)

(define-public (verify-badge
  (badge-id uint)
  (verified bool)
  (notes (string-ascii 100))
)
  (let
    (
      (verifier tx-sender)
      (badge (unwrap! (map-get? badges { badge-id: badge-id }) err-not-found))
    )
    (asserts! (is-authorized-issuer verifier) err-not-authorized)
    
    (map-set badge-verifications
      { badge-id: badge-id, verifier: verifier }
      {
        verified: verified,
        timestamp: stacks-block-height,
        notes: notes
      }
    )
    
    (ok true)
  )
)

;; Read-only Functions
(define-read-only (get-badge (badge-id uint))
  (ok (map-get? badges { badge-id: badge-id }))
)

(define-read-only (get-badge-type (type-name (string-ascii 50)))
  (ok (map-get? badge-types type-name))
)

(define-read-only (get-holder-badge-count (holder principal))
  (ok (default-to u0 (map-get? holder-badge-count holder)))
)

(define-read-only (get-holder-badge-at-index (holder principal) (index uint))
  (ok (map-get? holder-badges { holder: holder, index: index }))
)

(define-read-only (check-badge-validity (badge-id uint))
  (ok (is-badge-valid badge-id))
)

(define-read-only (get-verification
  (badge-id uint)
  (verifier principal)
)
  (ok (map-get? badge-verifications { badge-id: badge-id, verifier: verifier }))
)

(define-read-only (get-issuer-statistics (issuer principal))
  (ok (map-get? issuer-statistics issuer))
)

(define-read-only (is-issuer-authorized (issuer principal))
  (ok (is-authorized-issuer issuer))
)

(define-read-only (get-badge-counter)
  (ok (var-get badge-counter))
)

(define-read-only (is-privacy-enabled)
  (ok (var-get privacy-enabled))
)

(define-read-only (get-contract-admin)
  (ok (var-get contract-admin))
)

;; Initialize contract owner as authorized issuer
(map-set authorized-issuers contract-owner true)

;; title: badge-router
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

