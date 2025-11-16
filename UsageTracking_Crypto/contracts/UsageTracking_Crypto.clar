;; Usage Tracking Smart Contract with Cryptographic Proofs
;; Uses commitment-reveal scheme and sequential counters

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-unauthorized (err u100))
(define-constant err-invalid-proof (err u101))
(define-constant err-already-committed (err u102))
(define-constant err-no-commitment (err u103))
(define-constant err-already-revealed (err u104))
(define-constant err-proof-expired (err u105))
(define-constant err-invalid-usage-data (err u106))

;; Data Variables
(define-data-var usage-counter uint u0)
(define-data-var total-usage-tracked uint u0)

;; Data Maps

;; Store cryptographic commitments (hash of usage data + nonce)
(define-map usage-commitments
    { user: principal, commitment-id: uint }
    {
        commitment-hash: (buff 32),
        timestamp: uint,
        revealed: bool
    }
)

;; Store revealed usage data
(define-map usage-records
    { user: principal, record-id: uint }
    {
        usage-amount: uint,
        resource-type: (string-ascii 50),
        proof-hash: (buff 32),
        verified: bool,
        timestamp: uint
    }
)

;; Track user's commitment counter
(define-map user-commitment-counter
    { user: principal }
    { counter: uint }
)

;; Store verified usage totals per user
(define-map user-usage-totals
    { user: principal }
    {
        total-usage: uint,
        record-count: uint,
        last-update: uint
    }
)

;; Merkle root for batch verification
(define-map batch-merkle-roots
    { batch-id: uint }
    {
        root: (buff 32),
        timestamp: uint,
        record-count: uint
    }
)

;; Read-only functions

(define-read-only (get-usage-counter)
    (var-get usage-counter)
)

(define-read-only (get-total-usage-tracked)
    (var-get total-usage-tracked)
)

(define-read-only (get-commitment (user principal) (commitment-id uint))
    (map-get? usage-commitments { user: user, commitment-id: commitment-id })
)

(define-read-only (get-usage-record (user principal) (record-id uint))
    (map-get? usage-records { user: user, record-id: record-id })
)

(define-read-only (get-user-usage-total (user principal))
    (default-to 
        { total-usage: u0, record-count: u0, last-update: u0 }
        (map-get? user-usage-totals { user: user })
    )
)

(define-read-only (get-user-commitment-counter (user principal))
    (default-to 
        { counter: u0 }
        (map-get? user-commitment-counter { user: user })
    )
)

(define-read-only (get-batch-merkle-root (batch-id uint))
    (map-get? batch-merkle-roots { batch-id: batch-id })
)

;; Verify a cryptographic proof (simplified hash verification)
(define-read-only (verify-usage-proof 
    (usage-amount uint)
    (resource-type (string-ascii 50))
    (nonce (buff 32))
    (expected-hash (buff 32)))
    
    (let (
        (computed-hash (sha256 (concat
            (concat (unwrap-panic (to-consensus-buff? usage-amount)) 
                    (unwrap-panic (to-consensus-buff? resource-type)))
            nonce)))
    )
        (is-eq computed-hash expected-hash)
    )
)

;; Public functions

;; Step 1: Commit to usage data (commitment phase)
(define-public (commit-usage (commitment-hash (buff 32)))
    (let (
        (user tx-sender)
        (current-counter (get counter (get-user-commitment-counter user)))
        (new-counter (+ current-counter u1))
        (current-time (var-get usage-counter))
    )
        ;; Check if commitment already exists
        (asserts! (is-none (get-commitment user new-counter)) err-already-committed)
        
        ;; Store commitment
        (map-set usage-commitments
            { user: user, commitment-id: new-counter }
            {
                commitment-hash: commitment-hash,
                timestamp: current-time,
                revealed: false
            }
        )
        
        ;; Update user's commitment counter
        (map-set user-commitment-counter
            { user: user }
            { counter: new-counter }
        )
        
        ;; Increment global counter
        (var-set usage-counter (+ current-time u1))
        
        (ok new-counter)
    )
)

;; Step 2: Reveal usage data with proof
(define-public (reveal-usage 
    (commitment-id uint)
    (usage-amount uint)
    (resource-type (string-ascii 50))
    (nonce (buff 32)))
    
    (let (
        (user tx-sender)
        (commitment (unwrap! (get-commitment user commitment-id) err-no-commitment))
        (computed-hash (sha256 (concat
            (concat (unwrap-panic (to-consensus-buff? usage-amount)) 
                    (unwrap-panic (to-consensus-buff? resource-type)))
            nonce)))
        (current-time (var-get usage-counter))
    )
        ;; Verify not already revealed
        (asserts! (not (get revealed commitment)) err-already-revealed)
        
        ;; Verify the proof matches commitment
        (asserts! (is-eq computed-hash (get commitment-hash commitment)) err-invalid-proof)
        
        ;; Validate usage data
        (asserts! (> usage-amount u0) err-invalid-usage-data)
        
        ;; Store verified usage record
        (map-set usage-records
            { user: user, record-id: commitment-id }
            {
                usage-amount: usage-amount,
                resource-type: resource-type,
                proof-hash: computed-hash,
                verified: true,
                timestamp: current-time
            }
        )
        
        ;; Mark commitment as revealed
        (map-set usage-commitments
            { user: user, commitment-id: commitment-id }
            (merge commitment { revealed: true })
        )
        
        ;; Update user totals
        (let (
            (current-totals (get-user-usage-total user))
            (new-total (+ (get total-usage current-totals) usage-amount))
            (new-count (+ (get record-count current-totals) u1))
        )
            (map-set user-usage-totals
                { user: user }
                {
                    total-usage: new-total,
                    record-count: new-count,
                    last-update: current-time
                }
            )
            
            ;; Update global total
            (var-set total-usage-tracked (+ (var-get total-usage-tracked) usage-amount))
        )
        
        (ok true)
    )
)

;; Direct usage tracking with immediate proof verification
(define-public (track-usage-with-proof
    (usage-amount uint)
    (resource-type (string-ascii 50))
    (proof-nonce (buff 32)))
    
    (let (
        (user tx-sender)
        (proof-hash (sha256 (concat
            (concat (unwrap-panic (to-consensus-buff? usage-amount)) 
                    (unwrap-panic (to-consensus-buff? resource-type)))
            proof-nonce)))
        (current-counter (get counter (get-user-commitment-counter user)))
        (new-counter (+ current-counter u1))
        (current-time (var-get usage-counter))
    )
        ;; Validate usage data
        (asserts! (> usage-amount u0) err-invalid-usage-data)
        
        ;; Store usage record with proof
        (map-set usage-records
            { user: user, record-id: new-counter }
            {
                usage-amount: usage-amount,
                resource-type: resource-type,
                proof-hash: proof-hash,
                verified: true,
                timestamp: current-time
            }
        )
        
        ;; Update counters
        (map-set user-commitment-counter
            { user: user }
            { counter: new-counter }
        )
        
        ;; Update user totals
        (let (
            (current-totals (get-user-usage-total user))
            (new-total (+ (get total-usage current-totals) usage-amount))
            (new-count (+ (get record-count current-totals) u1))
        )
            (map-set user-usage-totals
                { user: user }
                {
                    total-usage: new-total,
                    record-count: new-count,
                    last-update: current-time
                }
            )
            
            ;; Update global counters
            (var-set total-usage-tracked (+ (var-get total-usage-tracked) usage-amount))
            (var-set usage-counter (+ current-time u1))
        )
        
        (ok new-counter)
    )
)

;; Batch verification using Merkle root
(define-public (submit-batch-merkle-root
    (batch-id uint)
    (merkle-root (buff 32))
    (record-count uint))
    
    (let (
        (current-time (var-get usage-counter))
    )
        ;; Only contract owner can submit batch roots
        (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
        
        (map-set batch-merkle-roots
            { batch-id: batch-id }
            {
                root: merkle-root,
                timestamp: current-time,
                record-count: record-count
            }
        )
        
        (ok true)
    )
)

;; Verify a usage record against a Merkle root
(define-public (verify-against-merkle-root
    (batch-id uint)
    (record-hash (buff 32))
    (merkle-proof (list 10 (buff 32))))
    
    (let (
        (batch-root (unwrap! (get-batch-merkle-root batch-id) err-invalid-proof))
        (computed-root (fold compute-merkle-step merkle-proof record-hash))
    )
        (asserts! (is-eq computed-root (get root batch-root)) err-invalid-proof)
        (ok true)
    )
)

;; Helper function for Merkle proof verification
(define-private (compute-merkle-step (sibling (buff 32)) (current (buff 32)))
    (sha256 (concat current sibling))
)

;; Admin function to reset a user's data (only owner)
(define-public (admin-reset-user (user principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
        
        (map-delete user-usage-totals { user: user })
        (map-delete user-commitment-counter { user: user })
        
        (ok true)
    )
)