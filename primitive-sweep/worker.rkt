#lang racket/base
;; Primitive sweep worker.
;;   racket worker.rkt list            -> print "mod name arities" for every target
;;   racket worker.rkt run LISTFILE START-PRIM START-COMBO
;;   racket worker.rkt show MOD NAME COMBO   -> print the call expression
(require racket/fixnum racket/flonum ffi/unsafe racket/future
         (for-syntax racket/base) racket/include racket/list racket/string racket/port racket/vector)
(include "prelude.rktl")
(include "pool.rktl")
(define (P m name) (dynamic-require (list 'quote m) name))
(include "derived.rktl")
(set! the-pool (vector-append the-pool derived-pool))

(define N (vector-length the-pool))
(define MODS '(#%kernel #%paramz #%flfxnum #%extfl #%network #%place #%futures #%foreign #%linklet
               #%runtime #%core #%boot #%expobs #%terminal #%read #%main #%utils #%place-struct))
(define SKIP '(exit emergency-exit subprocess shell-execute delete-file delete-directory
               rename-file-or-directory make-file-or-directory-link load-extension read-accept-compiled
               ;; inherently unsafe FFI operations
               ptr-ref ptr-set! memcpy memmove memset free ffi-call ffi-call-maker ffi-callback
               ffi-callback-maker make-sized-byte-string ptr-add ptr-add! ffi-obj make-late-weak-box
               malloc-immobile-cell free-immobile-cell cpointer-tag set-cpointer-tag! cpointer-push-tag!
               set-ptr-offset! make-late-weak-hasheq void/reference-sink
               ffi2-free ffi2-memcpy ffi2-memmove ffi2-memset ffi2-uintptr->ptr ffi-maybe-call-and-callback-core ffi-lib-unload
               ;; deliberately exit / block process
               exit-handler executable-yield-handler))

(define (targets)
  (define seen (make-hasheq))
  (for*/list ([m MODS]
              #:when #t
              [e (let-values ([(a b) (with-handlers ([exn:fail? (lambda (x) (values '() '()))])
                                       (module->exports (list 'quote m)))])
                   (for*/list ([p a] #:when (eqv? (car p) 0) [e (cdr p)]) (car e)))]
              #:unless (memq e SKIP)
              #:unless (regexp-match? #rx"^unsafe" (symbol->string e))
              #:when #t
              [v (in-value (with-handlers ([void (lambda (x) #f)]) (dynamic-require (list 'quote m) e)))]
              #:when (and (procedure? v) (not (hash-ref seen v #f))))
    (hash-set! seen v #t)
    (list m e)))

(define (arities v)
  (define mask (procedure-arity-mask v))
  (for/list ([k (in-range 0 5)] #:when (bitwise-bit-set? mask k)) k))

(define PAIR-LIMIT 12000)
(define RANDOM-COUNT 3000)
;; Deterministic list of argument-index tuples for a procedure
(define (combos name v)
  (apply append
         (for/list ([k (arities v)])
           (cond
             [(= k 0) (list '())]
             [(= k 1) (for/list ([i N]) (list i))]
             [(and (= k 2) (<= (* N N) PAIR-LIMIT))
              (for*/list ([i N] [j N]) (list i j))]
             [else
              (define g (vector->pseudo-random-generator
                         (vector (+ 1 (modulo (equal-hash-code (list name k)) 4294967086)) 2 3 4 5 6)))
              (parameterize ([current-pseudo-random-generator g])
                (append (for/list ([i N]) (make-list k i))
                        (for/list ([r (if (= k 2) (* 4 RANDOM-COUNT) RANDOM-COUNT)])
                          (for/list ([j k]) (random N)))))]))))

(define succ-table
  (let ([f (getenv "SUCC")])
    (if (and f (file-exists? f))
        (for/fold ([h (hasheq)]) ([l (in-list (call-with-input-file f (lambda (i) (for/list ([d (in-port read i)]) d))))])
          (hash-update h (car l) (lambda (old) (cons (cadr l) old)) '()))
        (hasheq))))
;; pass 2: from each successful tuple, replace one position with every pool value
(define (combos2 name v)
  (define succs (reverse (hash-ref succ-table name '())))
  (remove-duplicates
   (append
    (for*/list ([t (in-list succs)] [pos (in-range (length t))] [i N])
      (list-set t pos i))
    ;; and pairs of positions for 2+ args, randomly
    (let ([g (vector->pseudo-random-generator (vector (+ 1 (modulo (equal-hash-code name) 4294967086)) 2 3 4 5 6))])
      (parameterize ([current-pseudo-random-generator g])
        (for*/list ([t (in-list succs)] #:when (>= (length t) 2) [r 300])
          (define p1 (random (length t))) (define p2 (random (length t)))
          (list-set (list-set t p1 (random N)) p2 (random N))))))))

(define (probe listfile out)
  ;; find up to 6 successful tuples per prim and arity
  (define tgts (call-with-input-file listfile (lambda (i) (for/list ([l (in-lines i)]) (map string->symbol (string-split l))))))
  (define start (string->number (or (getenv "START") "0")))
  (with-output-to-file out #:exists 'append
    (lambda ()
      (for ([t (list-tail tgts start)] [pi (in-naturals start)])
        (define name (cadr t)) (define v (P (car t) name))
        (say "P ~a ~a" pi name)
        (for ([k (arities v)])
          (define found 0)
          (define touts 0)
          (for ([c (in-list (let ([cs (filter (lambda (c) (= (length c) k)) (combos name v))])
                              (take cs (min 4000 (length cs)))))]
                #:break (or (>= found 6) (>= touts 3)))
            (define rr (run-one name v c))
            (when (and (pair? rr) (eq? (car rr) 'timeout)) (set! touts (add1 touts)))
            (when (eq? 'ok rr)
              (set! found (add1 found))
              (writeln (list name c)) (flush-output)))))
      (say "ALLDONE"))))

(define (basic? r)
  (or (number? r) (string? r) (bytes? r) (symbol? r) (char? r) (boolean? r) (void? r) (null? r)
      (pair? r) (vector? r) (keyword? r) (eof-object? r) (path? r) (hash? r) (box? r)))
(define (derive listfile out)
  (define tgts (call-with-input-file listfile (lambda (i) (for/list ([l (in-lines i)]) (map string->symbol (string-split l))))))
  (define tags (make-hash))
  (for ([v the-pool]) (hash-set! tags (tag-of ((cdr v))) #t))
  (define start (string->number (or (getenv "START") "0")))
  (with-output-to-file out #:exists 'append
    (lambda ()
      (for ([t (list-tail tgts start)] [pi (in-naturals start)])
        (define m (car t)) (define name (cadr t)) (define v (P m name))
        (say "P ~a ~a" pi name)
        (define got 0)
        (define touts 0)
        (for* ([k (arities v)] #:when (<= k 3)
               [c (in-list (let ([cs (filter (lambda (c) (= (length c) k)) (combos name v))])
                             (take cs (min 400 (length cs)))))]
               #:break (or (>= got 2) (>= touts 3)))
          (set! ok-results #f)
          (when (getenv "DEBUG") (say "C ~s" c))
          (define rr (run-one name v c))
          (when (and (pair? rr) (eq? (car rr) 'timeout)) (set! touts (add1 touts)))
          (when (and (eq? 'ok rr) ok-results (= 1 (length ok-results)))
            (define r (car ok-results))
            (define tg (tag-of r))
            (unless (or (basic? r) (hash-ref tags tg #f))
              (hash-set! tags tg #t)
              (set! got (add1 got))
              (writeln `((P ',m ',name) ,@(cdr (show-call name c))))
              (flush-output)))))
      (say "ALLDONE"))))
(define (tag-of r)
  (define s (with-handlers ([void (lambda (e) "#<unprintable>")]) (format "~s" r)))
  (cond [(regexp-match #rx"^#<([a-zA-Z0-9-]+)" s) => cadr]
        [(struct? r) (format "~a" (vector-ref (struct->vector r) 0))]
        [else s]))

(define (show-call name combo)
  (cons name (for/list ([i combo]) (car (vector-ref the-pool i)))))

(define proto (current-output-port))
(define (say fmt . args) (apply fprintf proto fmt args) (newline proto) (flush-output proto))

(define SUSPICIOUS
  #rx"invalid memory reference|non-procedure|internal error|internal-error|not bound|Exception|atomic|incorrect number of arguments|car: |cdr: |vector-ref: |fixnum|record|\\$|#%"
  )

(define seen-who (make-hash))
(define (summarize-exn name e)
  (define msg (if (exn? e) (exn-message e) (format "non-exn raise: ~e" e)))
  (define who (let ([m (regexp-match #rx"^([^ :]+): " msg)]) (and m (cadr m))))
  (cond
    [(eq? e 'arg-failed) #f]
    [(and (equal? (getenv "PASS") "2") who (exn:fail? e) (not (equal? who (symbol->string name)))
          (not (member who '("raiser" "boom" "bad" "w")))
          (not (hash-ref seen-who (cons name who) #f)))
     (hash-set! seen-who (cons name who) #t)
     (list 'other-who msg)]
    [(not (exn? e)) (list 'non-exn msg)]
    [(regexp-match? #rx"invalid memory reference" msg) (list 'invalid-memory msg)]
    [(and who (not (equal? who (symbol->string name))) (exn:fail:contract? e)
          (not (member who '("raiser" "boom" "bad" "w")))
          (regexp-match? SUSPICIOUS msg))
     (list 'odd-who msg)]
    [else #f]))

(define CALL-TIMEOUT 1.0)

(define ok-results #f)
(define (run-one name v combo)
  (define cust (make-custodian))
  (custodian-limit-memory cust (* 512 1024 1024) cust)
  (define result #f)
  (define th
    (parameterize ([current-custodian cust]
                   [current-output-port (open-output-nowhere)]
                   [current-error-port (open-output-nowhere)]
                   [current-input-port (open-input-string "")])
      (thread (lambda ()
                (with-handlers ([(lambda (e) #t)
                                 (lambda (e) (set! result (summarize-exn name e)))])
                  (define args (with-handlers ([void (lambda (e) (raise 'arg-failed))])
                                 (for/list ([i combo]) ((cdr (vector-ref the-pool i))))))
                  (call-with-values
                   (lambda () (apply v args))
                   (lambda rs
                     (set! ok-results rs)
                     (set! result 'ok)
                     ;; print results too: printing odd objects has crashed before
                     (for ([r rs]) (write r (open-output-nowhere))))))))))
  (define done (sync/timeout CALL-TIMEOUT th))
  (custodian-shutdown-all cust)
  (cond
    [(not done) (kill-thread th) (list 'timeout "")]
    [else result]))

(define (run listfile start-prim start-combo)
  (define tgts (call-with-input-file listfile (lambda (i) (for/list ([l (in-lines i)]) (map string->symbol (string-split l))))))
  (for ([t (in-list (list-tail tgts start-prim))] [pi (in-naturals start-prim)])
    (define m (car t)) (define name (cadr t))
    (define v (dynamic-require (list 'quote m) name))
    (define cs (if (equal? (getenv "PASS") "2") (combos2 name v) (combos name v)))
    (say "P ~a ~a ~a ~a" pi m name (length cs))
    (define timeouts 0)
    (for ([c (in-list (if (= pi start-prim) (list-tail cs (min start-combo (length cs))) cs))]
          [ci (in-naturals (if (= pi start-prim) start-combo 0))])
      (say "C ~a" ci)
      (define r (run-one name v c))
      (when (and r (not (eq? r 'ok)))
        (say "R ~a ~a ~s" ci (car r) (let ([s (cadr r)]) (substring s 0 (min 300 (string-length s)))))
        ;; a timed-out call may still be running uninterruptibly: restart the process
        (when (eq? (car r) 'timeout) (exit 99))))
    (say "D ~a" pi))
  (say "ALLDONE"))

(module+ main
  (define args (current-command-line-arguments))
  (case (vector-ref args 0)
    [("list") (for ([t (targets)]) (printf "~a ~a\n" (car t) (cadr t)))]
    [("count") (for ([t (targets)])
                 (define v (dynamic-require (list 'quote (car t)) (cadr t)))
                 (printf "~a ~a ~a\n" (cadr t) (arities v) (length (combos (cadr t) v))))]
    [("run") (run (vector-ref args 1) (string->number (vector-ref args 2)) (string->number (vector-ref args 3)))]
    [("probe") (probe (vector-ref args 1) (vector-ref args 2))]
    [("derive") (derive (vector-ref args 1) (vector-ref args 2))]
    [("showc") (write (show-call (string->symbol (vector-ref args 1))
                                 (map string->number (cddr (vector->list args)))))]
    [("show") (let* ([m (string->symbol (vector-ref args 1))] [name (string->symbol (vector-ref args 2))]
                     [v (dynamic-require (list 'quote m) name)])
                (write (show-call name (list-ref (if (equal? (getenv "PASS") "2") (combos2 name v) (combos name v)) (string->number (vector-ref args 3))))))]))
