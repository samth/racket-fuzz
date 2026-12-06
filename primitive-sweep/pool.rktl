;; Value pool: each entry is a datum (for repro printing) and a thunk.
(define-syntax-rule (pool e ...) (vector (cons 'e (lambda () e)) ...))
(define the-pool
  (pool
   0 1 -1 2 7 255 256 -256 65536 #x10FFFF #x110000
   (most-positive-fixnum) (most-negative-fixnum) (add1 (most-positive-fixnum)) (sub1 (most-negative-fixnum))
   (expt 2 31) (- (expt 2 31)) (expt 2 32) (expt 2 63) (- (expt 2 63)) (expt 2 64) (sub1 (expt 2 64))
   (expt 10 400) (- (expt 7 300)) 
   0.0 -0.0 1.5 -1.0 +inf.0 -inf.0 +nan.0 1e300 4.9e-324 (exact->inexact (expt 2 62))
   1/3 -7/2 (/ (expt 10 400) 3)
   1+2i 1.5-2.0i +nan.0+nan.0i (make-rectangular 0 +inf.0) (make-polar 1.0 2.0)
   #\a #\nul (integer->char #xFFFF) #\U10FFFF #\λ
   "" "abc" "a\u0000b" (string (integer->char #xFFFF) (integer->char #x10FFFF)) (make-string 3 #\x) (string->immutable-string "imm") "λ.rkt" "f.txt" "sub/dir" "." ".." "a b"
   #"" #"abc" #"\377\376\0" (make-bytes 5 255) (bytes->immutable-bytes #"imm")
   'a '|| 'quote (string->uninterned-symbol "u") (string->unreadable-symbol "ur") '#:kw
   '() '(1 2 3) '(1 . 2) '(a b . c) (list (cons 1 2) (cons 'a 'b)) '((a 1) (b 2)) (list 1 'a "s" #\c) (let ([l (list 1 2)]) (set-mcdr! (mcons 1 2) l) l)
   (mcons 1 2) (mcons 1 '())
   (vector) (vector 1 2 3) (vector-immutable 'a 'b) (make-vector 4 #f) (ch-vec-raise) (imp-vec-bad)
   (fxvector 1 2) (flvector 1.0 2.0) (make-flvector 0)
   (box 1) (box-immutable 2) (ch-box-raise)
   (make-hash) (hash 'a 1 'b 2) (hasheq) (make-weak-hasheq) (make-hasheqv '((1 . 2))) (hashalw 1 2) (ch-hash-raise) (ch-hash-bad) (make-ephemeron-hash)
   (s 1 2) (o 1) (pf 1 2) (ap (lambda (x) x)) (ap 'notproc) (ap2 1) (px) (ch-struct-raise) struct:s struct:pf prop:x
   (ev never-evt) (ev 5) (evp 1) (iport (open-input-string "x")) (oport (open-output-bytes))
   (lambda () 1) (lambda (x) x) (lambda (x y) (cons x y)) (lambda (a b c) a) (lambda args args) (case-lambda [() 0] [(a b) 1])
   raiser bad-wrapper multi escaper (imp-proc-raise) (ch-proc-multi) void values
   (procedure-rename (lambda (x) x) 'renamed) (make-keyword-procedure (lambda (kws kw-args . rest) rest))
   (open-input-string "hello (1 2) #(3)") (open-input-bytes #"\377\0x") (open-output-bytes) (open-output-string)
   (open-output-nowhere) (let-values ([(i o) (make-pipe)]) i) (let-values ([(i o) (make-pipe 1)]) o)
   (bad-input-port) (weird-input-port) (bad-output-port) (weird-output-port) (tmp-file) eof
   (let ([p (open-input-string "abc")]) (close-input-port p) p)
   never-evt always-evt (make-semaphore 0) (make-semaphore 1) (make-channel) (alarm-evt +inf.0) (wrap-evt always-evt raiser) (handle-evt always-evt bad-wrapper) (guard-evt raiser) (choice-evt) (replace-evt always-evt bad-wrapper)
   (thread void) (thread (lambda () (sleep 1000))) (make-thread-group)
   (make-custodian) (let ([c (make-custodian)]) (custodian-shutdown-all c) c) (make-custodian-box (make-custodian) 1) (make-will-executor)
   (make-parameter 1) (make-parameter 1 raiser) current-output-port (make-derived-parameter (make-parameter 1) raiser raiser) (make-thread-cell 1) (current-parameterization)
   (make-continuation-prompt-tag) (default-continuation-prompt-tag) (make-continuation-mark-key) (current-continuation-marks)
   (call/cc (lambda (k) k)) (call/ec (lambda (k) k))
   (make-weak-box 1) (make-ephemeron 1 2) (make-inspector) (make-logger) (make-log-receiver (make-logger) 'debug)
   (make-security-guard (current-security-guard) raiser raiser) (make-plumber) (make-pseudo-random-generator) (current-namespace) (make-empty-namespace)
   (make-readtable #f #\a 'terminating-macro raiser) (datum->syntax #f '(a b)) (datum->syntax #f 'x) (quote-syntax x)
   (regexp "a+") (byte-regexp #"(a)|b") (pregexp "(?<=a)b") (byte-pregexp #"\\p{Ll}")
   (string->path "a/b") (bytes->path #"\377") (build-path 'up) (build-path 'same) (string->path-element "x")
   (srcloc 'src 1 2 3 4) (make-date 0 0 0 1 1 2000 0 0 #f 0) (exn:fail "m" (current-continuation-marks))
   (void) #t #f (make-placeholder 1) (make-hash-placeholder '()) (make-will-executor)
   (string->keyword "kw") (make-shared-bytes 4 0) (make-phantom-bytes 10) (make-cstruct-type (list _int))
   (malloc 8) (make-ctype _int raiser raiser) _int _double _pointer _void (make-fsemaphore 0) (future (lambda () 1)) (#%variable-reference)
   ))
