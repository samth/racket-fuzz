#lang racket/base
;; Turns successful calls found by `worker.rkt probe` into seed programs
;; for the `fuzz-eval` targets: one program per primitive, made of the
;; helper definitions it needs and up to `max-calls` calls.
;;
;;   racket make-seeds.rkt SUCC-FILE OUT-FILE [DICT-FILE]
;;
;; OUT-FILE gets one program per page (separated by form feeds), the
;; format of "../eval-programs.txt". DICT-FILE, if given, gets a
;; libFuzzer dictionary entry for every reachable primitive's name.
;;
;; Only calls that the fuzz evaluator can run are kept: the primitive and
;; every value must be reachable with a weak code inspector, and no value
;; may need a library outside `racket/base` and "../libs.rkt".
(require racket/list racket/string racket/set)

(define-values (succ-file out-file dict-file)
  (let ([a (current-command-line-arguments)])
    (values (vector-ref a 0) (vector-ref a 1) (and (> (vector-length a) 2) (vector-ref a 2)))))

(define (read-all f) (call-with-input-file f (lambda (i) (for/list ([d (in-port read i)]) d))))

;; prelude: (name . form)
(define prelude-forms (read-all "prelude.rktl"))
(define (defined-names f)
  (cond
    [(and (pair? f) (eq? (car f) 'struct))
     (define n (cadr f))
     (list n (string->symbol (format "struct:~a" n)) (string->symbol (format "~a?" n))
           (string->symbol (format "~a-a" n)) (string->symbol (format "set-~a-b!" n)) (string->symbol (format "~a-b" n)))]
    [(and (pair? f) (eq? (car f) 'define-values)) (cadr f)]
    [(and (pair? f) (eq? (car f) 'define)) (list (if (pair? (cadr f)) (caadr f) (cadr f)))]
    [else '()]))
(define (symbols-in v)
  (cond [(symbol? v) (list v)] [(pair? v) (append (symbols-in (car v)) (symbols-in (cdr v)))] [else '()]))

;; value pool exprs, in the same order as worker.rkt's pool
(define (pool-exprs f)
  (define d (for/first ([d (read-all f)]
                        #:when (and (pair? d) (eq? (car d) 'define) (pair? (caddr d)) (eq? (car (caddr d)) 'pool)))
              d))
  ;; (define the-pool (pool e ...)) or (define derived-pool (pool e ...))
  (cdr (caddr d)))
(define pool (list->vector (append (pool-exprs "pool.rktl") (pool-exprs "derived.rktl"))))

;; Names that a weak inspector can't reach, or that need other libraries
(define banned '(malloc make-ctype _int _double _pointer _void make-cstruct-type make-fsemaphore future
                 tmp-file P))
(define weak-ns
  (let ([ns (make-base-namespace)])
    (parameterize ([current-namespace ns])
      (namespace-require 'racket/fixnum) (namespace-require 'racket/flonum) (namespace-require 'racket/port))
    ns))
(define (accessible? m name)
  (parameterize ([current-code-inspector (make-inspector (current-code-inspector))]
                 [current-namespace weak-ns])
    (with-handlers ([exn? (lambda (e) #f)])
      (eval `(let () (local-require (only-in ',m ,name)) ,name))
      #t)))
(define base-ns (make-base-namespace))
(define (in-plain-base? name)
  (parameterize ([current-namespace base-ns])
    (with-handlers ([exn? (lambda (e) #f)]) (eval name) #t)))
(define (bound-in-base? name)
  (parameterize ([current-namespace weak-ns])
    (with-handlers ([exn? (lambda (e) #f)])
      (eval name) #t)))

;; derived values are ((P 'm 'name) arg ...): turn into a require + call
(define (rewrite e reqs)
  (cond
    [(and (pair? e) (pair? (car e)) (eq? (caar e) 'P))
     (define m (cadr (cadr (car e)))) (define n (cadr (caddr (car e))))
     (and (accessible? m n)
          (let ([args (for/list ([a (cdr e)]) (rewrite a reqs))])
            (and (andmap values args)
                 (begin (unless (bound-in-base? n) (set-add! reqs (list m n)))
                        (cons n args)))))]
    [(pair? e)
     (define a (rewrite (car e) reqs)) (define d (rewrite (cdr e) reqs))
     (and a (or d (null? (cdr e))) (cons a d))]
    [(and (symbol? e) (memq e banned)) #f]
    [else e]))

(define targets
  (for/hash ([l (call-with-input-file "targets.txt" (lambda (i) (for/list ([l (in-lines i)]) (string-split l))))])
    (values (string->symbol (cadr l)) (string->symbol (car l)))))

(define max-calls 12)
(define calls (make-hasheq))
(for ([l (read-all succ-file)])
  (define name (car l))
  (define m (hash-ref targets name #f))
  (when (and m (accessible? m name)
             (< (length (hash-ref calls name '())) max-calls))
    (define reqs (mutable-set))
    (define args (for/list ([i (cadr l)]) (and (< i (vector-length pool)) (rewrite (vector-ref pool i) reqs))))
    (when (andmap (lambda (a) (or a (not a))) args)
      (unless (memq #f args)
        (unless (bound-in-base? name) (set-add! reqs (list m name)))
        (hash-update! calls name (lambda (old) (append old (list (cons reqs (cons name args))))) '())))))

(define programs
  (for/list ([name (in-list (sort (hash-keys calls) symbol<?))])
    (define cs (hash-ref calls name))
    (define reqs (for*/set ([c cs] [r (car c)]) r))
    (define exprs (map cdr cs))
    (define syms (list->seteq (symbols-in exprs)))
    ;; helper definitions, including ones that other needed helpers use
    (define needed
      (let loop ([need syms])
        (define more
          (for*/seteq ([f prelude-forms]
                       #:when (for/or ([d (defined-names f)]) (set-member? need d))
                       [s (symbols-in f)])
            s))
        (define next (set-union need more))
        (if (= (set-count next) (set-count need)) need (loop next))))
    (define defs (for/list ([f prelude-forms]
                            #:when (for/or ([d (defined-names f)]) (set-member? needed d))
                            #:unless (memq 'tmp-file (defined-names f)))
                   f))
    (define lib-req
      (if (for/or ([s (in-set syms)]) (and (not (in-plain-base? s)) (bound-in-base? s)
                                           (not (for/or ([f prelude-forms]) (memq s (defined-names f))))))
          '((require racket/fixnum racket/flonum racket/port))
          '()))
    (define forms (append lib-req
                          (for/list ([r (sort (set->list reqs) symbol<? #:key cadr)])
                            `(require (only-in ',(car r) ,(cadr r))))
                          defs exprs))
    (define o (open-output-bytes))
    (for ([f forms]) (write f o) (newline o))
    (get-output-bytes o)))
(define kept (filter (lambda (bs) (<= (bytes-length bs) 4096)) programs))
(call-with-output-file out-file #:exists 'truncate
  (lambda (o)
    (for ([bs (in-list kept)] [i (in-naturals)])
      (unless (zero? i) (write-bytes #"\f\n" o))
      (write-bytes bs o))))
(when dict-file
  (call-with-output-file dict-file #:exists 'truncate
    (lambda (o)
      (for ([(name m) (in-hash targets)]
            #:when (accessible? m name))
        (fprintf o "~s\n" (symbol->string name))))))
(printf "~a programs from ~a primitives\n" (length kept) (hash-count calls))
