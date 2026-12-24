;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge cli store-file)
  #:use-module (goblins ocapn ids)
  #:use-module (concierge client)
  #:use-module (concierge config-file)
  #:use-module (concierge errors)
  #:use-module ((concierge utils) #:select (call-with-system-error non-empty))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:export (&store-file-error
            store-file-error?
            store-file-error
            &no-store-file-error
            no-store-file-error?
            no-store-file-error
            store-file-location
            read-store-file
            choose-sturdyref))

;;; Commentary:
;;;
;;; The store file holds the sturdyrefs of the store, the capability to
;;; administer it, so that they never appear on a command line, where
;;; 'ps' and the shell history would show them.  It has the format of
;;; the daemon's '--sturdyref-file': one sturdyref per line, one per
;;; netlayer.
;;;
;;; Code:

;; Raised when the store file cannot be read or gives no usable sturdyref.
(define-concierge-error (store-file-error file reason)
  "Return a &store-file-error for FILE, which gives no usable sturdyref
because of REASON, a string."
  "Cannot use the store file")

;; Raised when no store file is given anywhere.
(define-concierge-error (no-store-file-error)
  "Return a &no-store-file-error."
  "No store file given: pass --store-file=FILE, set \
CONCIERGE_STORE_FILE, or set store-file in the configuration file")

(define* (store-file-location cli-value configuration #:key (getenv getenv))
  "Return the store file: the first non-empty value among CLI-VALUE, the
value of --store-file, the CONCIERGE_STORE_FILE environment variable,
and the 'store-file' of the 'concierge' record CONFIGURATION returns,
a thunk called only when the others are empty.  Return #f if none is
set.  GETENV can be used in tests to mock the environment."
  (or (non-empty cli-value)
      (non-empty (getenv "CONCIERGE_STORE_FILE"))
      (concierge-store-file (configuration))))

(define (read-store-file file)
  "Return the sturdyrefs in FILE, one per non-blank line, in order.  Raise
&store-file-error if FILE cannot be read, has no sturdyref, or has a
line that is not one."
  (define (parse line)
    (guard (exception
            (#t (raise-exception
                 (store-file-error file
                                   (format #f "~s is not a sturdyref"
                                           line)))))
      (string->ocapn-id line)))
  (define lines
    (call-with-system-error
        (lambda (reason)
          (store-file-error file reason))
      (lambda ()
        (call-with-input-file file
          (lambda (port)
            (remove string-null?
                    (map string-trim-both
                         (string-split (get-string-all port) #\newline))))
          #:encoding "UTF-8"))))
  (match lines
    (() (raise-exception (store-file-error file "it holds no sturdyref")))
    (_ (map parse lines))))

(define* (choose-sturdyref file sturdyrefs preferred-netlayers
                           #:key (transports %client-transports))
  "Return the sturdyref among STURDYREFS, read from FILE, to connect to
the store with.  Only the sturdyrefs whose transport is in TRANSPORTS
count.  If several do, return the one whose transport comes first in
the list PREFERRED-NETLAYERS returns, a thunk called only then, and the
first one in file order if none of them is in that list.  Raise
&store-file-error if no sturdyref has a transport in TRANSPORTS."
  (define usable
    (filter (lambda (sturdyref)
              (memq (sturdyref-transport sturdyref) transports))
            sturdyrefs))
  (define (rank sturdyref preferences)
    (or (list-index (lambda (netlayer)
                      (eq? netlayer (sturdyref-transport sturdyref)))
                    preferences)
        (length preferences)))
  (match usable
    (()
     (raise-exception
      (store-file-error file
                        "it holds no sturdyref for a netlayer this \
client supports")))
    ((sturdyref) sturdyref)
    (_
     (most-preferred usable (preferred-netlayers) rank))))

;; Return the first of USABLE, sturdyrefs, with the lowest RANK among
;; PREFERENCES.  The sort is stable, so ties keep the file order.
(define (most-preferred usable preferences rank)
  (first (stable-sort usable
                      (lambda (a b)
                        (< (rank a preferences) (rank b preferences))))))
