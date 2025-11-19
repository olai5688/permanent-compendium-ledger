;; permanent-compendium-ledger

;; ========================================
;; PROTOCOL ADMINISTRATOR
;; ========================================
(define-constant PROTOCOL_OWNER tx-sender)

;; ========================================
;; RESPONSE CODES FOR OPERATIONS
;; ========================================
(define-constant ERR_RECORD_MISSING (err u401))
(define-constant ERR_DUPLICATE_RECORD (err u402)) 
(define-constant ERR_NAME_INVALID (err u403))
(define-constant ERR_AMOUNT_BOUNDS (err u404))
(define-constant ERR_UNAUTHORIZED_CALLER (err u405))
(define-constant ERR_TYPE_INVALID (err u406))
(define-constant ERR_ACTION_BLOCKED (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_CHECK_FAILED (err u409))
(define-constant ERR_ADDRESS_INVALID (err u410))
(define-constant ERR_MONITOR_ACTIVE (err u411))
(define-constant ERR_MONITOR_INACTIVE (err u412))

;; ========================================
;; GLOBAL COUNTERS
;; ========================================
(define-data-var record-sequence uint u0)

;; ========================================
;; RECORD STORAGE LAYER
;; ========================================

(define-map ledger-records
  { entry-id: uint }
  {
    title: (string-ascii 64),
    owner: principal,
    value: uint,
    creation-block: uint,
    category: (string-ascii 32),
    description: (string-ascii 128),
    tags: (list 10 (string-ascii 32))
  }
)

(define-map permission-registry
  { entry-id: uint, accessor: principal }
  { 
    is-allowed: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

(define-map surveillance-records
  { observer: principal, entry-id: uint }
  {
    tracking-initiated: uint,
    last-tracking-update: uint
  }
)

;; ========================================
;; RECORD MUTATION OPERATIONS
;; ========================================

(define-public (modify-record-attributes (entry-id uint) (new-title (string-ascii 64)) (new-value uint) 
                                           (new-category (string-ascii 32)) (new-description (string-ascii 128)) 
                                           (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get owner record-data) tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (> (len new-title) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-title) u65) ERR_NAME_INVALID)
    (asserts! (> new-value u0) ERR_AMOUNT_BOUNDS)
    (asserts! (< new-value u1000000000) ERR_AMOUNT_BOUNDS)
    (asserts! (> (len new-category) u0) ERR_TYPE_INVALID)
    (asserts! (< (len new-category) u33) ERR_TYPE_INVALID)
    (asserts! (> (len new-description) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-description) u129) ERR_NAME_INVALID)
    (asserts! (tag-collection-validator new-tags) ERR_NAME_INVALID)

    (map-set ledger-records
      { entry-id: entry-id }
      (merge record-data { 
        title: new-title, 
        value: new-value, 
        category: new-category, 
        description: new-description, 
        tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; RECORD ELIMINATION
;; ========================================

(define-public (eliminate-ledger-record (entry-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get owner record-data) tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-delete ledger-records { entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; SURVEILLANCE ACTIVATION
;; ========================================

(define-public (activate-record-surveillance (entry-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (permission-check entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (surveillance-status-check entry-id tx-sender)) ERR_MONITOR_ACTIVE)

    (map-insert surveillance-records
      { observer: tx-sender, entry-id: entry-id }
      {
        tracking-initiated: block-height,
        last-tracking-update: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SURVEILLANCE DEACTIVATION
;; ========================================

(define-public (deactivate-record-surveillance (entry-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (surveillance-status-check entry-id tx-sender) ERR_MONITOR_INACTIVE)

    (map-delete surveillance-records { observer: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; CRYPTOGRAPHIC VERIFICATION PROTOCOL
;; ========================================

(define-public (execute-cryptographic-verification (entry-id uint) (validation-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
      (permission-data (unwrap! (map-get? permission-registry { entry-id: entry-id, accessor: tx-sender }) ERR_PERMISSION_DENIED))
      (hash-computation (+ entry-id block-height (get value record-data)))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (permission-check entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-label) u0) ERR_NAME_INVALID)
    (asserts! (< (len operation-label) u33) ERR_NAME_INVALID)
    (asserts! (> validation-code u0) ERR_CHECK_FAILED)

    (asserts! (is-eq (mod hash-computation u1000) (mod validation-code u1000)) ERR_CHECK_FAILED)

    (map-set permission-registry
      { entry-id: entry-id, accessor: tx-sender }
      (merge permission-data { authorization-block: block-height })
    )

    (ok hash-computation)
  )
)

;; ========================================
;; EVENT LOGGING SYSTEM
;; ========================================

(define-public (record-access-event (entry-id uint) (event-type (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (permission-check entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len event-type) u0) ERR_NAME_INVALID)
    (asserts! (< (len event-type) u33) ERR_NAME_INVALID)
    (asserts! (> (len event-description) u0) ERR_NAME_INVALID)
    (asserts! (< (len event-description) u97) ERR_NAME_INVALID)

    (map-set permission-registry
      { entry-id: entry-id, accessor: tx-sender }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; OWNERSHIP REASSIGNMENT
;; ========================================

(define-public (reassign-record-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (ownership-verification entry-id tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_CHECK_FAILED)
    (asserts! (principal-validity-check new-owner) ERR_ADDRESS_INVALID)

    (map-set ledger-records
      { entry-id: entry-id }
      (merge record-data { owner: new-owner })
    )

    (map-set permission-registry
      { entry-id: entry-id, accessor: new-owner }
      {
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; DATA INTEGRITY VALIDATION
;; ========================================

(define-public (verify-record-integrity (entry-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
      (owner-permission (map-get? permission-registry { entry-id: entry-id, accessor: (get owner record-data) }))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (ownership-verification entry-id tx-sender) ERR_UNAUTHORIZED_CALLER)

    (asserts! (is-some owner-permission) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get title record-data)) u0) (< (len (get title record-data)) u65)) ERR_NAME_INVALID)
    (asserts! (and (> (get value record-data) u0) (< (get value record-data) u1000000000)) ERR_AMOUNT_BOUNDS)
    (asserts! (and (> (len (get category record-data)) u0) (< (len (get category record-data)) u33)) ERR_TYPE_INVALID)
    (asserts! (and (> (len (get description record-data)) u0) (< (len (get description record-data)) u129)) ERR_NAME_INVALID)
    (asserts! (tag-collection-validator (get tags record-data)) ERR_NAME_INVALID)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE CONTROL OVERRIDE
;; ========================================

(define-public (protocol-ownership-override (entry-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OWNER) ERR_UNAUTHORIZED_CALLER)
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (principal-validity-check new-owner) ERR_ADDRESS_INVALID)
    (asserts! (> (len justification) u0) ERR_NAME_INVALID)
    (asserts! (< (len justification) u65) ERR_NAME_INVALID)
    (asserts! (not (is-eq new-owner (get owner record-data))) ERR_CHECK_FAILED)

    (map-set ledger-records
      { entry-id: entry-id }
      (merge record-data { owner: new-owner })
    )

    (map-set permission-registry
      { entry-id: entry-id, accessor: new-owner }
      {
        is-allowed: true,
        authorized-by: PROTOCOL_OWNER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; HELPER VALIDATION FUNCTIONS
;; ========================================

(define-private (record-exists-check (entry-id uint))
  (is-some (map-get? ledger-records { entry-id: entry-id }))
)

(define-private (ownership-verification (entry-id uint) (caller principal))
  (match (map-get? ledger-records { entry-id: entry-id })
    entry-record (is-eq (get owner entry-record) caller)
    false
  )
)

(define-private (principal-validity-check (caller principal))
  (not (is-eq caller 'ST000000000000000000002AMW42H))
)

(define-private (permission-check (entry-id uint) (accessor principal))
  (match (map-get? permission-registry { entry-id: entry-id, accessor: accessor })
    access-record (get is-allowed access-record)
    false
  )
)

(define-private (surveillance-status-check (entry-id uint) (observer principal))
  (is-some (map-get? surveillance-records { observer: observer, entry-id: entry-id }))
)

;; ========================================
;; TAG PROCESSING UTILITIES
;; ========================================

(define-private (single-tag-validator (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (tag-collection-validator (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter single-tag-validator tags)) (len tags))
  )
)

;; ========================================
;; QUERY OPERATIONS
;; ========================================

(define-read-only (fetch-surveillance-state (entry-id uint))
  (ok (surveillance-status-check entry-id tx-sender))
)

(define-read-only (fetch-permission-state (entry-id uint) (accessor principal))
  (ok (permission-check entry-id accessor))
)

;; ========================================
;; RECORD INITIALIZATION
;; ========================================

(define-public (initialize-ledger-record (title (string-ascii 64)) (value uint) (category (string-ascii 32)) 
                                      (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len title) u0) ERR_NAME_INVALID)
    (asserts! (< (len title) u65) ERR_NAME_INVALID)
    (asserts! (> value u0) ERR_AMOUNT_BOUNDS)
    (asserts! (< value u1000000000) ERR_AMOUNT_BOUNDS)
    (asserts! (> (len category) u0) ERR_TYPE_INVALID)
    (asserts! (< (len category) u33) ERR_TYPE_INVALID)
    (asserts! (> (len description) u0) ERR_NAME_INVALID)
    (asserts! (< (len description) u129) ERR_NAME_INVALID)
    (asserts! (tag-collection-validator tags) ERR_NAME_INVALID)

    (map-insert ledger-records
      { entry-id: next-record-id }
      {
        title: title,
        owner: tx-sender,
        value: value,
        creation-block: block-height,
        category: category,
        description: description,
        tags: tags
      }
    )

    (map-insert permission-registry
      { entry-id: next-record-id, accessor: tx-sender }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set record-sequence next-record-id)
    (ok next-record-id)
  )
)

;; ========================================
;; PERMISSION GRANTING MECHANISM
;; ========================================

(define-public (grant-record-permission (entry-id uint) (accessor principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (ownership-verification entry-id tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq accessor tx-sender)) ERR_CHECK_FAILED)

    (map-set permission-registry
      { entry-id: entry-id, accessor: accessor }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PERMISSION REMOVAL MECHANISM
;; ========================================

(define-public (remove-record-permission (entry-id uint) (accessor principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
      (permission-data (unwrap! (map-get? permission-registry { entry-id: entry-id, accessor: accessor }) ERR_UNAUTHORIZED_CALLER))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (ownership-verification entry-id tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq accessor tx-sender)) ERR_CHECK_FAILED)

    (map-delete permission-registry { entry-id: entry-id, accessor: accessor })
    (if (surveillance-status-check entry-id accessor)
      (map-delete surveillance-records { observer: accessor, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; MASS PERMISSION REVOCATION
;; ========================================

(define-public (purge-all-permissions (entry-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-records { entry-id: entry-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check entry-id) ERR_RECORD_MISSING)
    (asserts! (ownership-verification entry-id tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-set permission-registry
      { entry-id: entry-id, accessor: tx-sender }
      { 
        is-allowed: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

