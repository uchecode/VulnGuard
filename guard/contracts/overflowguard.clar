;; OverflowGuard - Integer Overflow/Underflow Detection Engine
;; Advanced arithmetic boundary analysis for Clarity contracts

(define-constant admin tx-sender)
(define-constant err-access-denied (err u400))
(define-constant err-invalid-analysis (err u401))
(define-constant err-analysis-exists (err u402))
(define-constant err-no-data (err u403))

;; Risk levels
(define-constant risk-critical u5)
(define-constant risk-high u4)
(define-constant risk-medium u3)
(define-constant risk-low u2)
(define-constant risk-info u1)

;; Clarity integer boundaries
(define-constant max-uint u340282366920938463463374607431768211455)
(define-constant max-int-positive 170141183460469231731687303715884105727)
(define-constant min-int-negative -170141183460469231731687303715884105728)

;; Analysis result storage
(define-map overflow-analyses
    { target-contract: principal, analysis-id: uint }
    {
        timestamp: uint,
        total-operations-analyzed: uint,
        vulnerable-operations: uint,
        critical-risks: uint,
        high-risks: uint,
        medium-risks: uint,
        overall-risk-score: uint,
        is-safe: bool
    }
)

;; Detailed findings
(define-map overflow-findings
    { target-contract: principal, analysis-id: uint, finding-id: uint }
    {
        operation-name: (string-ascii 128),
        risk-level: uint,
        vulnerability-pattern: (string-ascii 256),
        attack-vector: (string-ascii 512),
        remediation-steps: (string-ascii 512),
        operand-location: (string-ascii 256),
        exploitability: uint
    }
)

;; Arithmetic operation dependency tracking
(define-map operation-profiles
    { target-contract: principal, operation-id: uint }
    {
        operation-name: (string-ascii 128),
        uses-unchecked-add: bool,
        uses-unchecked-sub: bool,
        uses-unchecked-mul: bool,
        uses-unchecked-div: bool,
        operands-user-controlled: bool,
        result-used-in-transfer: bool
    }
)

;; Contract-level registry
(define-map analyzed-contracts
    { target-contract: principal }
    {
        total-analyses: uint,
        last-analysis-id: uint,
        first-analysis-block: uint,
        last-update: uint,
        current-risk-level: uint
    }
)

(define-data-var analysis-counter uint u0)

;; Detection patterns

(define-private (detect-addition-overflow
    (uses-unchecked-add bool)
    (operands-user-controlled bool)
    (result-used-in-transfer bool)
    (operation-name (string-ascii 128)))

    (if (and uses-unchecked-add operands-user-controlled)
        (some {
            pattern: "unchecked-addition-overflow",
            risk: (if result-used-in-transfer risk-critical risk-high),
            vector: "User-controlled operands passed to unchecked addition can wrap around uint max boundary, producing unexpected small values",
            fix: "Validate operands before addition or use safe-add pattern: asserts! (>= (+ a b) a)",
            location: operation-name,
            exploit-score: (if result-used-in-transfer u95 u80)
        })
        none
    )
)

(define-private (detect-subtraction-underflow
    (uses-unchecked-sub bool)
    (operands-user-controlled bool)
    (result-used-in-transfer bool)
    (operation-name (string-ascii 128)))

    (if (and uses-unchecked-sub operands-user-controlled)
        (some {
            pattern: "unchecked-subtraction-underflow",
            risk: (if result-used-in-transfer risk-critical risk-high),
            vector: "Subtracting a larger uint from a smaller one wraps to max-uint, enabling attackers to manufacture artificially large balances",
            fix: "Always assert subtrahend <= minuend before subtracting: asserts! (>= a b) before (- a b)",
            location: operation-name,
            exploit-score: (if result-used-in-transfer u95 u82)
        })
        none
    )
)

(define-private (detect-multiplication-overflow
    (uses-unchecked-mul bool)
    (operands-user-controlled bool)
    (operation-name (string-ascii 128)))

    (if (and uses-unchecked-mul operands-user-controlled)
        (some {
            pattern: "unchecked-multiplication-overflow",
            risk: risk-high,
            vector: "Multiplying two large user-supplied uints can silently overflow, producing near-zero results used in downstream logic",
            fix: "Divide max-uint by one operand and assert the other is within that bound before multiplying",
            location: operation-name,
            exploit-score: u78
        })
        none
    )
)

(define-private (detect-division-by-zero
    (uses-unchecked-div bool)
    (divisor-user-controlled bool)
    (operation-name (string-ascii 128)))

    (if (and uses-unchecked-div divisor-user-controlled)
        (some {
            pattern: "division-by-zero",
            risk: risk-medium,
            vector: "User-supplied divisor of zero causes a runtime panic, halting contract execution and enabling denial-of-service",
            fix: "Assert divisor is non-zero before every division: asserts! (not (is-eq divisor u0))",
            location: operation-name,
            exploit-score: u65
        })
        none
    )
)

(define-private (detect-cast-truncation
    (casts-to-smaller-type bool)
    (value-user-controlled bool)
    (operation-name (string-ascii 128)))

    (if (and casts-to-smaller-type value-user-controlled)
        (some {
            pattern: "integer-cast-truncation",
            risk: risk-medium,
            vector: "Casting a large user-controlled integer to a narrower type silently truncates high bits, corrupting computed values",
            fix: "Validate the value fits within the target type's range before casting",
            location: operation-name,
            exploit-score: u60
        })
        none
    )
)

;; Main analysis entry point
(define-public (analyze-overflow-risk
    (target-contract principal)
    (operation-name (string-ascii 128))
    (uses-unchecked-add bool)
    (uses-unchecked-sub bool)
    (uses-unchecked-mul bool)
    (uses-unchecked-div bool)
    (operands-user-controlled bool)
    (divisor-user-controlled bool)
    (result-used-in-transfer bool)
    (casts-to-smaller-type bool))

    (let (
        (analysis-id (var-get analysis-counter))
        (current-time stacks-block-height)

        (addition-vuln    (detect-addition-overflow uses-unchecked-add operands-user-controlled result-used-in-transfer operation-name))
        (subtraction-vuln (detect-subtraction-underflow uses-unchecked-sub operands-user-controlled result-used-in-transfer operation-name))
        (multiply-vuln    (detect-multiplication-overflow uses-unchecked-mul operands-user-controlled operation-name))
        (divzero-vuln     (detect-division-by-zero uses-unchecked-div divisor-user-controlled operation-name))
        (cast-vuln        (detect-cast-truncation casts-to-smaller-type operands-user-controlled operation-name))

        (critical-count (+
            (if (and (is-some addition-vuln) result-used-in-transfer) u1 u0)
            (if (and (is-some subtraction-vuln) result-used-in-transfer) u1 u0)))
        (high-count (+
            (if (and (is-some addition-vuln) (not result-used-in-transfer)) u1 u0)
            (if (and (is-some subtraction-vuln) (not result-used-in-transfer)) u1 u0)
            (if (is-some multiply-vuln) u1 u0)))
        (medium-count (+
            (if (is-some divzero-vuln) u1 u0)
            (if (is-some cast-vuln) u1 u0)))

        (total-vulns (+ critical-count (+ high-count medium-count)))
        (risk-score (+
            (* critical-count u30)
            (+ (* high-count u20) (* medium-count u10))))
    )
        (map-set overflow-analyses
            { target-contract: target-contract, analysis-id: analysis-id }
            {
                timestamp: current-time,
                total-operations-analyzed: u1,
                vulnerable-operations: (if (> total-vulns u0) u1 u0),
                critical-risks: critical-count,
                high-risks: high-count,
                medium-risks: medium-count,
                overall-risk-score: risk-score,
                is-safe: (is-eq total-vulns u0)
            }
        )

        (if (is-some addition-vuln)
            (record-overflow-finding target-contract analysis-id u1 (unwrap-panic addition-vuln))
            true)
        (if (is-some subtraction-vuln)
            (record-overflow-finding target-contract analysis-id u2 (unwrap-panic subtraction-vuln))
            true)
        (if (is-some multiply-vuln)
            (record-overflow-finding target-contract analysis-id u3 (unwrap-panic multiply-vuln))
            true)
        (if (is-some divzero-vuln)
            (record-overflow-finding target-contract analysis-id u4 (unwrap-panic divzero-vuln))
            true)
        (if (is-some cast-vuln)
            (record-overflow-finding target-contract analysis-id u5 (unwrap-panic cast-vuln))
            true)

        (map-set analyzed-contracts
            { target-contract: target-contract }
            (match (map-get? analyzed-contracts { target-contract: target-contract })
                existing {
                    total-analyses: (+ (get total-analyses existing) u1),
                    last-analysis-id: analysis-id,
                    first-analysis-block: (get first-analysis-block existing),
                    last-update: current-time,
                    current-risk-level: risk-score
                }
                {
                    total-analyses: u1,
                    last-analysis-id: analysis-id,
                    first-analysis-block: current-time,
                    last-update: current-time,
                    current-risk-level: risk-score
                }
            )
        )

        (var-set analysis-counter (+ analysis-id u1))
        (ok {
            analysis-id: analysis-id,
            vulnerabilities-found: total-vulns,
            risk-score: risk-score,
            is-safe: (is-eq total-vulns u0)
        })
    )
)

(define-private (record-overflow-finding
    (target-contract principal)
    (analysis-id uint)
    (finding-id uint)
    (vuln {
        pattern: (string-ascii 256),
        risk: uint,
        vector: (string-ascii 512),
        fix: (string-ascii 512),
        location: (string-ascii 128),
        exploit-score: uint
    }))

    (begin
        (map-set overflow-findings
            { target-contract: target-contract, analysis-id: analysis-id, finding-id: finding-id }
            {
                operation-name: (get location vuln),
                risk-level: (get risk vuln),
                vulnerability-pattern: (get pattern vuln),
                attack-vector: (get vector vuln),
                remediation-steps: (get fix vuln),
                operand-location: (get location vuln),
                exploitability: (get exploit-score vuln)
            }
        )
        true
    )
)

;; Read-only queries

(define-read-only (get-analysis-results (target-contract principal) (analysis-id uint))
    (map-get? overflow-analyses { target-contract: target-contract, analysis-id: analysis-id })
)

(define-read-only (get-finding-details (target-contract principal) (analysis-id uint) (finding-id uint))
    (map-get? overflow-findings { target-contract: target-contract, analysis-id: analysis-id, finding-id: finding-id })
)

(define-read-only (get-contract-risk-profile (target-contract principal))
    (map-get? analyzed-contracts { target-contract: target-contract })
)

(define-read-only (is-contract-vulnerable (target-contract principal) (analysis-id uint))
    (match (map-get? overflow-analyses { target-contract: target-contract, analysis-id: analysis-id })
        results (ok (not (get is-safe results)))
        err-no-data
    )
)

(define-read-only (get-risk-score (target-contract principal) (analysis-id uint))
    (match (map-get? overflow-analyses { target-contract: target-contract, analysis-id: analysis-id })
        results (ok (get overall-risk-score results))
        err-no-data
    )
)

(define-read-only (get-total-analyses)
    (ok (var-get analysis-counter))
)