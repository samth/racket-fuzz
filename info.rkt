#lang info

(define collection "racket-fuzz")
(define deps '("base"))
(define pkg-desc "Fuzz targets for Racket CS")
(define license '(Apache-2.0 OR MIT))
(define compile-omit-paths '("primitive-sweep"))
