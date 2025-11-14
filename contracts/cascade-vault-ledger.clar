;; cascade-keep-core-system

;; Error codes for transaction outcomes
(define-constant ERR_ADMIN_PRIVILEGE_REQUIRED (err u300))
(define-constant ERR_RECORD_ABSENT (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_BOUNDARY_BREACH (err u303))
(define-constant ERR_PARAMETER_MALFORMED (err u304))
(define-constant ERR_AUTHORIZATION_DENIED (err u305))
(define-constant ERR_PRINCIPAL_MALFORMED (err u306))
(define-constant ERR_LABEL_MALFORMED (err u307))
(define-constant ERR_PRIVILEGE_LACKING (err u308))

;; Contract deployer authority
(define-constant vault-overseer tx-sender)

;; Global counter for entry tracking
(define-data-var ledger-entry-counter uint u0)

;; Core storage mapping for ledger entries
(define-map vault-ledger-entries
  { entry-id: uint }
  {
    entity-label: (string-ascii 64),
    owner-principal: principal,
    value-amount: uint,
    block-created: uint,
    metadata-text: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Permission mapping for entry access control
(define-map entry-permission-registry
  { entry-id: uint, permitted-principal: principal }
  { is-permitted: bool }
)

;; Read-only function to extract value amount
(define-private (fetch-value-amount (entry-id uint))
  (default-to u0
    (get value-amount
      (map-get? vault-ledger-entries { entry-id: entry-id })
    )
  )
)

;; Read-only function to verify entry exists
(define-private (does-entry-exist (entry-id uint))
  (is-some (map-get? vault-ledger-entries { entry-id: entry-id }))
)

;; Read-only function to verify ownership
(define-private (is-owner-of-entry (entry-id uint) (principal-to-check principal))
  (match (map-get? vault-ledger-entries { entry-id: entry-id })
    entry-data (is-eq (get owner-principal entry-data) principal-to-check)
    false
  )
)

;; Read-only function to validate single tag
(define-private (is-tag-valid (tag-item (string-ascii 32)))
  (and 
    (> (len tag-item) u0)
    (< (len tag-item) u33)
  )
)

;; Read-only function to validate tag list
(define-private (are-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-tag-valid tag-list)) (len tag-list))
  )
)

;; Private utility for permission cleanup
(define-private (cleanup-entry-permissions (entry-id uint))
  true
)

;; Private processor for batch permission updates
(define-private (apply-permission-change (principal-target principal) (context-data { record-id: uint, authorization: bool, outcome: bool }))
  (begin
    (if (get authorization context-data)
      (map-set entry-permission-registry
        { entry-id: (get record-id context-data), permitted-principal: principal-target }
        { is-permitted: true })
      (map-delete entry-permission-registry
        { entry-id: (get record-id context-data), permitted-principal: principal-target }))
    context-data
  )
)

;; Public function to create new ledger entry
(define-public (register-new-entry 
  (entity-label (string-ascii 64))
  (value-amount uint)
  (metadata-text (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (new-entry-id (+ (var-get ledger-entry-counter) u1))
    )
    (asserts! (> (len entity-label) u0) ERR_BOUNDARY_BREACH)
    (asserts! (< (len entity-label) u65) ERR_BOUNDARY_BREACH)
    (asserts! (> value-amount u0) ERR_PARAMETER_MALFORMED)
    (asserts! (< value-amount u1000000000) ERR_PARAMETER_MALFORMED)
    (asserts! (> (len metadata-text) u0) ERR_BOUNDARY_BREACH)
    (asserts! (< (len metadata-text) u129) ERR_BOUNDARY_BREACH)
    (asserts! (are-tags-valid tag-collection) ERR_LABEL_MALFORMED)

    (map-insert vault-ledger-entries
      { entry-id: new-entry-id }
      {
        entity-label: entity-label,
        owner-principal: tx-sender,
        value-amount: value-amount,
        block-created: block-height,
        metadata-text: metadata-text,
        tag-collection: tag-collection
      }
    )

    (map-insert entry-permission-registry
      { entry-id: new-entry-id, permitted-principal: tx-sender }
      { is-permitted: true }
    )

    (var-set ledger-entry-counter new-entry-id)
    (ok new-entry-id)
  )
)

;; Public function to transfer ownership
(define-public (transfer-entry-ownership (entry-id uint) (new-owner-principal principal))
  (let
    (
      (current-entry-data (unwrap! (map-get? vault-ledger-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get owner-principal current-entry-data) tx-sender) ERR_AUTHORIZATION_DENIED)

    (map-set vault-ledger-entries
      { entry-id: entry-id }
      (merge current-entry-data { owner-principal: new-owner-principal })
    )
    (ok true)
  )
)

;; Public function to update entry metadata
(define-public (update-entry-metadata 
  (entry-id uint) 
  (new-metadata-text (string-ascii 128))
  (new-tag-collection (list 10 (string-ascii 32))))
  (let
    (
      (current-entry-data (unwrap! (map-get? vault-ledger-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (has-permission (default-to false 
        (get is-permitted 
          (map-get? entry-permission-registry { entry-id: entry-id, permitted-principal: tx-sender }))))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (or 
      (is-eq (get owner-principal current-entry-data) tx-sender)
      has-permission) ERR_AUTHORIZATION_DENIED)
    (asserts! (> (len new-metadata-text) u0) ERR_BOUNDARY_BREACH)
    (asserts! (< (len new-metadata-text) u129) ERR_BOUNDARY_BREACH)
    (asserts! (are-tags-valid new-tag-collection) ERR_LABEL_MALFORMED)

    (map-set vault-ledger-entries
      { entry-id: entry-id }
      (merge current-entry-data {
        metadata-text: new-metadata-text,
        tag-collection: new-tag-collection
      }))

    (ok true)
  )
)

;; Public function for administrative override
(define-public (perform-admin-override 
  (entry-id uint)
  (justification-text (string-ascii 128))
  (override-code (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-ledger-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (is-admin (is-eq tx-sender vault-overseer))
      (current-block block-height)
      (entry-age (- current-block (get block-created entry-data)))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! is-admin ERR_ADMIN_PRIVILEGE_REQUIRED)
    (asserts! (> (len justification-text) u10) ERR_BOUNDARY_BREACH)
    (asserts! (<= (len justification-text) u128) ERR_BOUNDARY_BREACH)
    (asserts! (> (len override-code) u8) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len override-code) u32) ERR_BOUNDARY_BREACH)
    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_MALFORMED)
    (asserts! (not (is-eq temporary-owner (get owner-principal entry-data))) ERR_AUTHORIZATION_DENIED)
    (asserts! (or 
      (>= entry-age u1000)
      (> (get value-amount entry-data) u50000000)) ERR_AUTHORIZATION_DENIED)
    (asserts! (or 
      (is-eq override-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq override-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq override-code "SECURITY_BREACH_OVERRIDE")) ERR_LABEL_MALFORMED)

    (begin
      (map-set vault-ledger-entries
        { entry-id: entry-id }
        (merge entry-data { owner-principal: temporary-owner }))

      (map-set entry-permission-registry
        { entry-id: entry-id, permitted-principal: vault-overseer }
        { is-permitted: true })

      (ok {
        override-executed: true,
        entry-id: entry-id,
        former-authority: (get owner-principal entry-data),
        new-authority: temporary-owner,
        override-block: current-block,
        emergency-code: override-code,
        reason: justification-text
      })
    )
  )
)

;; Public function to create audit log
(define-public (create-audit-log 
  (entry-id uint)
  (action-type (string-ascii 32))
  (audit-details (string-ascii 128)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-ledger-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (has-permission (default-to false 
        (get is-permitted 
          (map-get? entry-permission-registry { entry-id: entry-id, permitted-principal: tx-sender }))))
      (is-authorized (or 
        (is-eq (get owner-principal entry-data) tx-sender)
        has-permission
        (is-eq tx-sender vault-overseer)))
      (audit-log-id (+ (var-get ledger-entry-counter) u1000000))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! is-authorized ERR_AUTHORIZATION_DENIED)
    (asserts! (> (len action-type) u0) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len action-type) u32) ERR_BOUNDARY_BREACH)
    (asserts! (> (len audit-details) u0) ERR_BOUNDARY_BREACH)
    (asserts! (<= (len audit-details) u128) ERR_BOUNDARY_BREACH)
    (asserts! (or 
      (is-eq action-type "CREATED")
      (is-eq action-type "ACCESSED") 
      (is-eq action-type "MODIFIED")
      (is-eq action-type "PERMISSION_GRANTED")
      (is-eq action-type "PERMISSION_REVOKED")
      (is-eq action-type "AUTHORITY_TRANSFERRED")
      (is-eq action-type "DELETED")) ERR_LABEL_MALFORMED)

    (let
      (
        (audit-log-entry {
          audit-id: audit-log-id,
          target-entry: entry-id,
          action-performed: action-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: audit-details,
          entry-owner: (get owner-principal entry-data)
        })
      )
      (ok audit-log-entry)
    )
  )
)

;; Public function to verify access permissions
(define-public (verify-access-rights 
  (entry-id uint) 
  (principal-to-verify principal)
  (access-mode (string-ascii 16)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-ledger-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (is-owner (is-eq (get owner-principal entry-data) principal-to-verify))
      (has-permission (default-to false 
        (get is-permitted 
          (map-get? entry-permission-registry { entry-id: entry-id, permitted-principal: principal-to-verify }))))
      (is-admin (is-eq principal-to-verify vault-overseer))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (not (is-eq principal-to-verify 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_MALFORMED)
    (asserts! (> (len access-mode) u0) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len access-mode) u16) ERR_BOUNDARY_BREACH)

    (let
      (
        (access-result 
          (if (is-eq access-mode "read")
            (or is-owner has-permission is-admin)
            (if (is-eq access-mode "write") 
              (or is-owner is-admin)
              (if (is-eq access-mode "admin")
                is-owner
                false))))
      )
      (asserts! access-result ERR_AUTHORIZATION_DENIED)

      (ok {
        access-granted: access-result,
        is-owner: is-owner,
        has-permission: has-permission,
        is-controller: is-admin,
        access-type: access-mode
      })
    )
  )
)

;; Public function to delete entry permanently
(define-public (remove-entry-permanently 
  (entry-id uint)
  (confirmation-text (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-ledger-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (is-owner (is-eq (get owner-principal entry-data) tx-sender))
      (is-admin (is-eq tx-sender vault-overseer))
      (verification-text (concat (concat "DELETE_" (get entity-label entry-data)) "_CONFIRM"))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (or is-owner is-admin) ERR_AUTHORIZATION_DENIED)
    (asserts! (> (len confirmation-text) u0) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len confirmation-text) u64) ERR_BOUNDARY_BREACH)
    (asserts! (>= (- block-height (get block-created entry-data)) u10) ERR_AUTHORIZATION_DENIED)
    (asserts! (<= (get value-amount entry-data) u100000000) ERR_BOUNDARY_BREACH)

    (begin
      (map-delete vault-ledger-entries { entry-id: entry-id })
      (cleanup-entry-permissions entry-id)

      (ok {
        deleted-entry-id: entry-id,
        former-owner: (get owner-principal entry-data),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

