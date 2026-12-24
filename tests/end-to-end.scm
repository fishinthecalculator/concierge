;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests end-to-end)
  #:use-module (goblins)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (config)
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge config)
  #:use-module (concierge crypto-sealers)
  #:use-module ((concierge identity) #:select (%sealing-scheme))
  #:use-module (concierge errors)
  #:use-module (concierge main)
  #:use-module (concierge cli exec)
  #:use-module (concierge cli operations)
  #:use-module (concierge cli errors)
  #:use-module ((concierge store main) #:select (^store-front))
  #:use-module (ice-9 binary-ports)
  #:use-module (ice-9 exceptions)
  #:use-module ((ice-9 ftw) #:select (scandir))
  #:use-module ((ice-9 iconv) #:select (bytevector->string))
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector? string->utf8))
  #:use-module (srfi srfi-64)
  #:use-module (tests actors)
  #:use-module (tests utils))

;;; A store vat and a client vat talking CapTP over Goblins' fake
;;; netlayer, so no real network is needed.

(define network-vat (spawn-vat #:name 'network))
(define network (with-vat network-vat (spawn ^fake-network)))

(define-values (store-vat store-mycapn store-netlayer)
  (make-node network-vat network "store"))
(define-values (client-vat client-mycapn client-netlayer)
  (make-node network-vat network "client"))

(define-values (seal unseal sealed?)
  (with-vat client-vat (spawn-crypto-sealer-triplet %sealing-scheme)))

(define store (with-vat store-vat (spawn ^secrets-store)))

(define store-sref
  (await-promise store-vat
    (lambda ()
      (<- store-mycapn 'register store 'fake))))

(define empty-store-sref
  (await-promise store-vat
    (lambda ()
      (<- store-mycapn 'register (spawn ^secrets-store) 'fake))))

(define (list-empty-store)
  "Run list-secrets against an empty store from the client vat.  Return
the exit code and what was printed to the output port."
  (define output (open-output-string))
  (define code
    (list-secrets client-vat
                  (with-vat client-vat
                    (<- client-mycapn 'enliven empty-store-sref))
                  #:output-port output
                  #:error-port (open-output-string)))
  (values code (get-output-string output)))

(define (enliven-store)
  "Return a vow for the store, enlivened from the client vat."
  (with-vat client-vat
    (<- client-mycapn 'enliven store-sref)))

(define* (client-get name #:optional (unseal unseal))
  "Run get-secret for NAME from the client vat, unsealing with UNSEAL.
Return the exit code and the bytes written to the output port."
  (define store-vow (enliven-store))
  (define-values (output get-bytes) (open-bytevector-output-port))
  (define code
    (get-secret client-vat store-vow unseal name
                #:output-port output
                #:error-port (open-output-string)))
  (values code (get-bytes)))

(define* (client-set name value #:key (seal seal) (unseal unseal)
                     (recipients '()) (exact? #f))
  "Run set-secret from the client vat to store VALUE, a bytevector, under
NAME, with the identity SEAL and UNSEAL, also sealing for RECIPIENTS,
and only for them if EXACT? is true.  Return the exit code."
  (set-secret client-vat (enliven-store) seal unseal name value
              #:recipients recipients
              #:exact? exact?
              #:error-port (open-output-string)))

(client-set "password" (string->utf8 "secret"))

(define (set-and-get name value)
  "Store VALUE under NAME from the client vat and get it back.  Return
the exit code of the set and the bytes the get wrote."
  (define code (client-set name value))
  (receive (_ output) (client-get name)
    (list code output)))

(define (stored-value name)
  "Return the value the store holds for NAME."
  (with-vat store-vat
    ($ ($ store 'get name) 'get)))

(define (other-identity-get name)
  "Run get-secret for NAME with an unsealer of another identity.  Return
the exit code and what was printed to the error port."
  (define-values (_seal other-unseal _sealed?)
    (with-vat client-vat (spawn-crypto-sealer-triplet %sealing-scheme)))
  (exit-code-and-errors
   (lambda (error-port)
     (get-secret client-vat (enliven-store) other-unseal name
                 #:output-port (open-output-string)
                 #:error-port error-port))))

(test-begin "end-to-end")

(test-equal "get an existing secret over CapTP"
  (list 0 (string->utf8 "secret"))
  (receive (code output) (client-get "password") (list code output)))

(test-equal "get a missing secret over CapTP"
  '(3 #vu8())
  (receive (code output) (client-get "missing") (list code output)))

(test-equal "set a new secret over CapTP"
  (list 0 (string->utf8 "new-value"))
  (set-and-get "new" (string->utf8 "new-value")))

(test-equal "overwrite a secret over CapTP"
  (list 0 (string->utf8 "newer-value"))
  (set-and-get "new" (string->utf8 "newer-value")))

(test-equal "binary values keep their exact bytes"
  '(0 #vu8(0 255 10 13 10))
  (set-and-get "binary" #vu8(0 255 10 13 10)))

(test-equal "an empty value round trips"
  '(0 #vu8())
  (set-and-get "empty" #vu8()))

(test-equal "path-like names work over CapTP"
  (list 0 (string->utf8 "peer"))
  (set-and-get "wireguard/peer1" (string->utf8 "peer")))

(test-equal "non-Latin names and values work over CapTP"
  (list 0 (string->utf8 "банан"))
  (set-and-get "ვაშლი/груша" (string->utf8 "банан")))

(test-assert "the store holds only ciphertext of a non-Latin value"
  (receive (stored) (stored-value "ვაშლი/груша")
    (and (bytevector? stored)
         (not (contains-text? stored "банан")))))

(test-assert "the store holds only ciphertext"
  (receive (stored) (stored-value "new")
    (and (bytevector? stored)
         (not (contains-text? stored "newer-value")))))

(test-equal "another identity cannot read a secret"
  '(2 "Request failed: Cannot unseal: the value is not sealed for this \
unsealer, or was changed.\n")
  (other-identity-get "password"))

(test-equal "remove a secret over CapTP"
  '(0 3)
  (list (remove-secret client-vat (enliven-store) "new"
                       #:error-port (open-output-string))
        (receive (code _) (client-get "new") code)))

(test-equal "remove a missing secret over CapTP"
  '(3 "No secret named \"missing\".\n")
  (exit-code-and-errors
   (lambda (error-port)
     (remove-secret client-vat (enliven-store) "missing"
                    #:error-port error-port))))

(define (client-list)
  "Run list-secrets from the client vat.  Return the exit code and what
was printed to the output port."
  (define output (open-output-string))
  (define code
    (list-secrets client-vat (enliven-store)
                  #:output-port output
                  #:error-port (open-output-string)))
  (values code (get-output-string output)))

(test-equal "list secrets over CapTP"
  '(0 "a\nbinary\nempty\npassword\nwireguard/peer1\nვაშლი/груша\n")
  (begin
    (client-set "a" (string->utf8 "a-value"))
    (receive (code output) (client-list) (list code output))))

(test-equal "list an empty store over CapTP"
  '(0 "")
  (receive (code output) (list-empty-store) (list code output)))

(define (store-set-errors name)
  "Run set-secret for NAME from the client vat, bypassing the CLI's
check of the name.  Return the exit code and what was printed to the
error port."
  (exit-code-and-errors
   (lambda (error-port)
     (set-secret client-vat (enliven-store) seal unseal name
                 (string->utf8 "secret")
                 #:error-port error-port))))

(test-equal "the store rejects a name with a newline"
  '(2 "Request failed: Unknown error occurred with remote object.\n")
  (store-set-errors "a\nb"))

(test-equal "the store rejects a name with a .. segment"
  '(2 "Request failed: Unknown error occurred with remote object.\n")
  (store-set-errors "a/../b"))

;;; Recipients.

(define-values (other-seal other-unseal _other-sealed?)
  (with-vat client-vat (spawn-crypto-sealer-triplet %sealing-scheme)))

(define (public-key seal)
  "Return the public key the identity of SEAL seals for."
  (match (with-vat client-vat ($ seal))
    ((key) key)))

(define (contains-bytes? haystack needle)
  "Return #t if the bytevector NEEDLE occurs in the bytevector
HAYSTACK."
  (and (string-contains (bytevector->string haystack "ISO-8859-1")
                        (bytevector->string needle "ISO-8859-1"))
       #t))

(test-equal "a recipient can get a secret"
  (list 0 0 (string->utf8 "shared"))
  (receive (code output)
      (begin
        (client-set "shared" (string->utf8 "shared")
                    #:recipients (list (public-key other-seal)))
        (client-get "shared" other-unseal))
    (list (client-set "shared" (string->utf8 "shared")) code output)))

(test-equal "setting a secret again keeps its recipients"
  (list 0 (string->utf8 "shared, again"))
  (begin
    (client-set "shared" (string->utf8 "shared, again"))
    (receive (code output) (client-get "shared" other-unseal)
      (list code output))))

(test-assert "the store holds neither plaintext nor public keys"
  (receive (stored) (stored-value "shared")
    (not (or (contains-text? stored "shared, again")
             (contains-bytes? stored (public-key seal))
             (contains-bytes? stored (public-key other-seal))))))

(test-equal "setting a secret an identity cannot open fails"
  (list 0 2 (string->utf8 "theirs"))
  (list (client-set "theirs" (string->utf8 "theirs")
                    #:seal other-seal #:unseal other-unseal)
        (client-set "theirs" (string->utf8 "mine"))
        (receive (_ output) (client-get "theirs" other-unseal) output)))

(define-values (third-seal third-unseal _third-sealed?)
  (with-vat client-vat (spawn-crypto-sealer-triplet %sealing-scheme)))

(define (get-code name unseal)
  "Return the exit code of get-secret for NAME with UNSEAL."
  (receive (code _output) (client-get name unseal)
    code))

(define (set-exact-and-get)
  "Seal a secret for two other identities, set it again with EXACT? and
only one of them.  Return the exit code of the second set and of a get
by this identity and each of the other two."
  (client-set "exact" (string->utf8 "old")
              #:recipients (list (public-key other-seal)
                                 (public-key third-seal)))
  (list (client-set "exact" (string->utf8 "new")
                    #:recipients (list (public-key other-seal))
                    #:exact? #t)
        (get-code "exact" unseal)
        (get-code "exact" other-unseal)
        (get-code "exact" third-unseal)))

(test-equal "set --exact drops the recipients not given, but keeps its own"
  '(0 0 0 2)
  (set-exact-and-get))

(test-equal "set --exact with no recipients keeps only its own"
  '(0 0 2)
  (list (client-set "exact" (string->utf8 "newer") #:exact? #t)
        (get-code "exact" unseal)
        (get-code "exact" other-unseal)))

(test-equal "set --exact fails on a secret this identity cannot open"
  (list 2 (string->utf8 "theirs"))
  (list (client-set "theirs" (string->utf8 "mine") #:exact? #t)
        (receive (_ output) (client-get "theirs" other-unseal) output)))

(define (pipe-get-to-set name recipient)
  "Get NAME and set it again with its bytes, also sealing for RECIPIENT,
as 'concierge get | concierge set --recipient' does.  Return the exit
code of the set."
  (receive (_code value) (client-get name)
    (client-set name value #:recipients (list recipient))))

(define (add-recipient-by-pipe)
  "Set a secret for this identity only, then add a recipient by piping
get to set.  Return the exit codes of the first set, of a get by the
recipient before the pipe, of the pipe's set, and of a get by the
recipient after it, and the bytes that get wrote."
  (define set-code (client-set "piped" (string->utf8 "piped")))
  (define code-before (get-code "piped" third-unseal))
  (define pipe-code (pipe-get-to-set "piped" (public-key third-seal)))
  (receive (code-after output) (client-get "piped" third-unseal)
    (list set-code code-before pipe-code code-after output)))

(test-equal "piping get to set adds a recipient and keeps the value"
  (list 0 2 0 0 (string->utf8 "piped"))
  (add-recipient-by-pipe))

(test-equal "get refuses a value that is not an envelope"
  '(2 "Request failed: The secret's value is not in the format this \
client writes.\n")
  (begin
    (with-vat store-vat
      ($ store 'set "bare"
         (with-vat client-vat ($ seal (string->utf8 "bare")))))
    (exit-code-and-errors
     (lambda (error-port)
       (get-secret client-vat (enliven-store) unseal "bare"
                   #:output-port (open-output-string)
                   #:error-port error-port)))))

;;; The identity show command.

(define (run-identity . arguments)
  "Run 'concierge identity show ARGUMENTS...'.  Return the exit code, what
was printed to stdout, and what was printed to stderr."
  (define options
    (getopt-config-auto (cons* "concierge" "identity" "show" arguments)
                        %configuration))
  (define output-port (open-output-string))
  (define error-port (open-output-string))
  (define code
    (with-output-to-port output-port
      (lambda ()
        (with-error-to-port error-port
          (lambda ()
            (main "identity" "show" options #:config-file #f))))))
  (list code (get-output-string output-port) (get-output-string error-port)))

(test-assert "identity prints the same public key on every run"
  (call-with-temporary-directory
   (lambda (directory)
     (define option (string-append "--identity-directory=" directory))
     (match (list (run-identity option) (run-identity option))
       (((0 output "") (0 output* ""))
        (and (string-prefix? "cpk:" output)
             (string=? output output*)))))))

(test-equal "identity prints the recipient of an SSH host key"
  '(0 "cpk:pCc1mZueU-xqLYbEpgum7EgSpU3o-VIsHkqEt4-BHTY\n" "")
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/key"))
     (call-with-output-file file
       (lambda (port)
         (display "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCjWgS/Crc42pAAnEHWXhO+gKT7vbEHEmkt6i3jlLFEdgAAAIiTZkEpk2ZB
KQAAAAtzc2gtZWQyNTUxOQAAACCjWgS/Crc42pAAnEHWXhO+gKT7vbEHEmkt6i3jlLFEdg
AAAEBIxcqddApx2CzeldgyQGhktt+aaP9F4swBga/TovfN7qNaBL8KtzjakACcQdZeE76A
pPu9sQcSaS3qLeOUsUR2AAAABHRlc3QB
-----END OPENSSH PRIVATE KEY-----
" port))
       #:encoding "UTF-8")
     (run-identity (string-append "--ssh-host-key=" file)))))

(test-equal "identity refuses two identity sources"
  '(2 "" "Give either --identity-directory or --ssh-host-key, not both.\n")
  (run-identity "--identity-directory=/tmp" "--ssh-host-key=/tmp/key"))

(define (parse-arguments verb . arguments)
  "Parse the command line 'concierge secret VERB ARGUMENTS...'.  Return
the options, or '(quit (1)) if guile-config rejects the command line."
  ;; guile-config reports an invalid argument with (throw 'quit 1).
  (guard (exception
          ((eq? (exception-kind exception) 'quit)
           (list (exception-kind exception) (exception-args exception))))
    (parameterize ((current-error-port (open-output-string)))
      (getopt-config-auto (cons* "concierge" "secret" verb arguments)
                          %configuration))))

(define (parse-set-arguments . arguments)
  "Like parse-arguments, for the set subcommand."
  (apply parse-arguments "set" arguments))

(define (parsed-secret-names name)
  "Return the secret name each of get, set, and remove parse from NAME."
  (map (lambda (verb)
         (option-ref (parse-arguments verb name) '(secret)))
       '("get" "set" "remove")))

(test-equal "the client rejects a name with a newline"
  '(quit (1))
  (parse-set-arguments "a\nb"))

(test-equal "the client rejects a name with a .. segment"
  '(quit (1))
  (parse-set-arguments "../a"))

(test-equal "the client rejects a name with non-ASCII punctuation"
  '(quit (1))
  (parse-set-arguments "苹果？"))   ; Chinese "pingguo" (apple)

(test-equal "the client accepts names in any script"
  ;; Arabic "tuffah" (apple), Chinese "pingguo" (apple), Georgian
  ;; "vashli/mskhali" (apple/pear).
  '("تفاح" "苹果" "ვაშლი/მსხალი")
  (map (lambda (name)
         (option-ref (parse-set-arguments name) '(secret)))
       '("تفاح" "苹果" "ვაშლი/მსხალი")))

(test-equal "the client normalizes secret names to NFC"
  '("ぶどう" "ぶどう" "ぶどう")
  ;; Japanese "budou" (grape): ふ followed by a combining dakuten
  ;; (U+3099) becomes the precomposed ぶ.
  (parsed-secret-names "\u3075\u3099\u3069\u3046"))

(test-equal "set accepts repeated --recipient options"
  '("cpk:a" "cpk:b")
  (option-ref (parse-set-arguments "--recipient=cpk:a" "--recipient=cpk:b"
                                   "a")
              'recipient))

(test-equal "set takes --exact, off by default"
  '(#t #f)
  (map (lambda (arguments)
         (option-ref (apply parse-set-arguments arguments) 'exact))
       '(("--exact" "password") ("password"))))

(test-equal "set has no extra recipients by default"
  '()
  (option-ref (parse-set-arguments "a") 'recipient))

(test-equal "set reads the value from --file"
  "/tmp/value"
  (option-ref (parse-set-arguments "--file=/tmp/value" "a") 'file))

(test-equal "set reads the value from stdin by default"
  #f
  (option-ref (parse-set-arguments "a") 'file))

(test-equal "read the value from a port, exactly"
  #vu8(0 1 10)
  (read-secret-value #:input-port (open-bytevector-input-port #vu8(0 1 10))))

(test-equal "read an empty value from a port"
  #vu8()
  (read-secret-value #:input-port (open-bytevector-input-port #vu8())))

(define (read-file-value bytes)
  "Write BYTES to a temporary file and read it back with
read-secret-value."
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/value"))
     (call-with-output-file file
       (lambda (port) (put-bytevector port bytes))
       #:binary #t)
     (read-secret-value file))))

(test-equal "read the value from a file, exactly"
  #vu8(0 255 10)
  (read-file-value #vu8(0 255 10)))

(define (missing-file-error)
  "Return the description of the error raised when reading the value
from a file that doesn't exist."
  (guard (exception
          ((secret-file-error? exception)
           (describe-exception exception)))
    (read-secret-value "/nonexistent/value")))

(test-equal "reading a missing file raises &secret-file-error"
  "Cannot read the secret value: /nonexistent/value: No such file or directory."
  (missing-file-error))

(define (run-without-store-file . arguments)
  "Run 'concierge ARGUMENTS...' with no configuration file and no
CONCIERGE_STORE_FILE.  Return the exit code and what was printed to
stderr."
  (exit-code-and-errors
   (lambda (error-port)
     (parameterize ((current-error-port error-port))
       (main "secret" "get"
             (getopt-config-auto (cons "concierge" arguments)
                                 %configuration)
             #:config-file #f
             #:getenv (const #f))))))

(test-equal "fail without a store file, or with an empty --store-file"
  (make-list 2 '(2 "No store file given: pass --store-file=FILE, set \
CONCIERGE_STORE_FILE, or set store-file in the configuration file.\n"))
  (list (run-without-store-file "secret" "get" "password")
        (run-without-store-file "secret" "get" "--store-file=" "password")))

(test-equal "a noun without a verb prints its help and exits with 0"
  0
  (with-output-to-port (open-output-string)
    (lambda ()
      (parse-options (getopt-config-auto '("concierge" "secret")
                                         %configuration)))))

;;; The grant get command.

(define (grant-sref name label)
  "Grant LABEL read-only access to the secret NAME and return the grant's
sturdyref."
  (await-promise store-vat
    (lambda ()
      (match ($ store 'share name label)
        ((_swiss-num . grant)
         (<- store-mycapn 'register grant 'fake))))))

(define* (client-fetch sref #:key (unseal unseal) (output-file #f)
                       (mode #o600) (owner -1) (group -1))
  "Run fetch-secret for the grant SREF from the client vat, unsealing
with UNSEAL, writing to OUTPUT-FILE, if given, with MODE, OWNER, and
GROUP.  Return the exit code, the bytes written to the output port, and
what was printed to the error port."
  (define-values (output get-bytes) (open-bytevector-output-port))
  (define error-port (open-output-string))
  (define code
    (fetch-secret client-vat
                  (with-vat client-vat
                    (<- client-mycapn 'enliven sref))
                  unseal
                  #:output-file output-file
                  #:mode mode
                  #:owner owner
                  #:group group
                  #:output-port output
                  #:error-port error-port))
  (list code (get-bytes) (get-output-string error-port)))

(define (file-bytes file)
  "Return the contents of FILE as a bytevector."
  (call-with-input-file file get-bytevector-all #:binary #t))

(define (directory-files directory)
  "Return the names of the files in DIRECTORY, sorted."
  (scandir directory (lambda (name) (not (member name '("." ".."))))))

(test-equal "fetch writes a granted secret to the output port"
  (list 0 (string->utf8 "secret") "")
  (client-fetch (grant-sref "password" "db1")))

(define (fetch-after-rotation)
  "Grant access to a secret, set it again, and fetch it through the
grant.  Return what fetch-secret returns."
  (client-set "rotated" (string->utf8 "old"))
  (define sref (grant-sref "rotated" "db1"))
  (client-set "rotated" (string->utf8 "new"))
  (client-fetch sref))

(test-equal "fetch through a grant gets the latest value"
  (list 0 (string->utf8 "new") "")
  (fetch-after-rotation))

(define (fetch-to-new-file)
  "Fetch a secret with a non-Latin name and value to a file in
directories that do not exist yet.  Return the exit code, the file's
bytes, its mode, user ID, and group ID, and the modes of the
directories fetch created."
  ;; Japanese, apple (ringo).
  (client-set "りんご" (string->utf8 "梨"))  ; Chinese, pear (li).
  (call-with-temporary-directory
   (lambda (directory)
     ;; Japanese, apple (ringo).
     (define parent (string-append directory "/secrets/りんご"))
     (define file (string-append parent "/value"))
     (match (client-fetch (grant-sref "りんご" "db1")
                          #:output-file file
                          #:mode #o440
                          #:owner (getuid)
                          #:group (getgid))
       ((code output errors)
        (define status (stat file))
        (list code output errors
              (file-bytes file)
              (stat:perms status)
              (stat:uid status)
              (stat:gid status)
              (map (lambda (directory)
                     (stat:perms (stat directory)))
                   (list (dirname parent) parent))))))))

(test-equal "fetch writes the value to a new file in new directories"
  (list 0 #vu8() "" (string->utf8 "梨") #o440 (getuid) (getgid)
        (make-list 2 (logand #o755 (lognot (umask)))))
  (fetch-to-new-file))

(define* (fetch-over-existing-file #:key (unseal unseal))
  "Write a file, then fetch a secret over it, unsealing with UNSEAL.
Return the exit code, what the file holds, and the files in its
directory."
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/password"))
     (call-with-output-file file
       (lambda (port)
         (put-bytevector port (string->utf8 "old")))
       #:binary #t)
     (match (client-fetch (grant-sref "password" "db1")
                          #:unseal unseal
                          #:output-file file)
       ((code _output _errors)
        (list code (file-bytes file) (directory-files directory)))))))

(test-equal "fetch replaces an existing file and leaves no temporary file"
  (list 0 (string->utf8 "secret") '("password"))
  (fetch-over-existing-file))

(define (other-unsealer)
  "Return the unsealer of a new identity."
  (receive (_seal other-unseal _sealed?)
      (with-vat client-vat (spawn-crypto-sealer-triplet %sealing-scheme))
    other-unseal))

(test-equal "a fetch that cannot open the value leaves the file alone"
  (list 2 (string->utf8 "old") '("password"))
  (fetch-over-existing-file #:unseal (other-unsealer)))

(define (fetch-under-regular-file)
  "Fetch a secret to a file whose parent is a regular file.  Return the
exit code, what was printed to the error port, and the expected error
message."
  (call-with-temporary-directory
   (lambda (directory)
     (define parent (string-append directory "/plain"))
     (define file (string-append parent "/password"))
     (call-with-output-file parent (const #t) #:binary #t)
     (match (client-fetch (grant-sref "password" "db1")
                          #:output-file file)
       ((code _output errors)
        (list code errors
              (format #f "Request failed: Cannot write the secret value: \
~a: Not a directory.\n" file)))))))

(test-assert "fetch reports a file it cannot write"
  (match (fetch-under-regular-file)
    ((2 errors expected) (string=? errors expected))
    (_ #f)))

(define (run-grant-get-command . arguments)
  "Run 'concierge grant get ARGUMENTS...' through parse-options.  Return
the exit code and what was printed to stderr."
  (exit-code-and-errors
   (lambda (error-port)
     (parameterize ((current-error-port error-port))
       (parse-options
        (getopt-config-auto (cons* "concierge" "grant" "get" arguments)
                            %configuration))))))

(test-equal "grant get requires a grant"
  '(quit (1))
  (guard (exception
          ((eq? (exception-kind exception) 'quit)
           (list (exception-kind exception) (exception-args exception))))
    (parameterize ((current-error-port (open-output-string)))
      (getopt-config-auto '("concierge" "grant" "get" "--output=/tmp/password")
                          %configuration))))

(test-equal "grant get fails with --owner, --group, or --mode but no --output"
  (make-list 3 '(2 "--owner, --group, and --mode need --output.\n"))
  (map (lambda (option)
         (run-grant-get-command option "ocapn://store.fake/s/x"))
       '("--owner=root" "--group=root" "--mode=400")))

(test-equal "grant get fails for an unknown owner before connecting"
  ;; Russian, apple (yabloko).
  '(2 "Unknown user: яблоко.\n")
  (run-grant-get-command "--output=/tmp/password"
                         "--owner=яблоко"
                         "ocapn://store.fake/s/x"))

(test-equal "grant get fails for an unknown group before connecting"
  ;; Russian, pear (grusha).
  '(2 "Unknown group: груша.\n")
  (run-grant-get-command "--output=/tmp/password"
                         "--group=груша"
                         "ocapn://store.fake/s/x"))

(test-equal "--mode is read in octal"
  #o440
  (option-ref (getopt-config-auto '("concierge" "grant" "get" "--mode=0440"
                                    "ocapn://store.fake/s/x")
                                  %configuration)
              'mode))

;;; The secret share, secret revoke, secret grants, and store grants
;;; commands, through a '^store-front' as the daemon serves it: its 'share'
;;; returns sturdyref strings.

(define front-sref
  (await-promise store-vat
    (lambda ()
      (<- store-mycapn 'register
          (spawn ^store-front store store-mycapn (list store-netlayer))
          'fake))))

(define (enliven-front)
  "Return a vow for the store front, enlivened from the client vat."
  (with-vat client-vat
    (<- client-mycapn 'enliven front-sref)))

(define (client-grant name label)
  "Run share-secret for NAME and LABEL from the client vat.  Return the
exit code, what was printed to the output port, and what was printed to
the error port."
  (define output (open-output-string))
  (define error-port (open-output-string))
  (define code
    (share-secret client-vat (enliven-front) name label
                  #:output-port output
                  #:error-port error-port))
  (list code (get-output-string output) (get-output-string error-port)))

(define (client-revoke name label)
  "Run revoke-grant for NAME and LABEL from the client vat.  Return the
exit code and what was printed to the error port."
  (exit-code-and-errors
   (lambda (error-port)
     (revoke-grant client-vat (enliven-front) name label
                   #:error-port error-port))))

(define (client-list-grants . name)
  "Run list-secret-grants for NAME, or list-grants without it, from the
client vat.  Return the exit code, what was printed to the output port,
and what was printed to the error port."
  (define output (open-output-string))
  (define error-port (open-output-string))
  (define code
    (match name
      (()
       (list-grants client-vat (enliven-front)
                    #:output-port output #:error-port error-port))
      ((name)
       (list-secret-grants client-vat (enliven-front) name
                           #:output-port output #:error-port error-port))))
  (list code (get-output-string output) (get-output-string error-port)))

(define (printed-sturdyrefs output)
  "Return the lines of OUTPUT, the output of share-secret."
  (string-split (string-trim-right output #\newline) #\newline))

(define (grant-and-fetch name label)
  "Grant LABEL access to NAME through the front and fetch the secret
through the one sturdyref printed.  Return grant-secret's exit code,
the number of sturdyrefs it printed, and the exit code and bytes of the
fetch."
  (match (client-grant name label)
    ((code output _errors)
     (match (printed-sturdyrefs output)
       ((sref)
        (match (client-fetch (string->ocapn-id sref))
          ((fetch-code bytes _) (list code 1 fetch-code bytes))))
       (srefs (list code (length srefs)))))))

(test-equal "grant prints one sturdyref per netlayer, usable by fetch"
  (list 0 1 0 (string->utf8 "secret"))
  (grant-and-fetch "password" "db1-myapp"))

(test-equal "granting again prints the same sturdyrefs"
  (client-grant "password" "db2-myapp")
  (client-grant "password" "db2-myapp"))

(test-equal "a non-Latin label works"
  (list 0 1 0 (string->utf8 "secret"))
  ;; Japanese, apple (ringo).
  (grant-and-fetch "password" "りんご"))

(test-equal "grant fails for a missing secret"
  '(3 "" "No secret named \"missing\".\n")
  (client-grant "missing" "db1-myapp"))

(test-equal "grant fails when the store rejects the label"
  2
  (car (client-grant "password" "")))

(test-equal "revoke-grant reports whether the grant existed"
  (list '(0 "")
        ;; Georgian, apple (vashli).
        '(3 "No grant labeled \"ვაშლი\" for the secret \"password\".\n"))
  (begin
    (client-grant "password" "ვაშლი")
    (list (client-revoke "password" "ვაშლი")
          (client-revoke "password" "ვაშლი"))))

(test-equal "share and revoke parse a secret and a --label in NFC"
  ;; French, peach (pêche): e followed by a combining circumflex
  ;; (U+0302) becomes the precomposed ê.
  (make-list 2 '("password" "pêche"))
  (map (lambda (verb)
         (define options
           (parse-arguments verb "--label=pe\u0302che" "password"))
         (list (option-ref options '(secret)) (option-ref options 'label)))
       '("share" "revoke")))

(test-equal "share and revoke reject an empty label, a control character, or a line separator"
  (make-list 6 '(quit (1)))
  (list (parse-arguments "share" "--label=" "password")
        (parse-arguments "revoke" "--label=" "password")
        (parse-arguments "share" "--label=db1\tweb1" "password")
        ;; Georgian, apple (vashli), with a newline.
        (parse-arguments "revoke" "--label=ვაშლი\n" "password")
        (parse-arguments "share" "--label=db1\u2028web1" "password")
        (parse-arguments "revoke" "--label=db1\u2029web1" "password")))

(test-equal "share and revoke fail without --label before connecting"
  (make-list 2 '(2 "No label given: pass --label=LABEL.\n"))
  (map (lambda (verb)
         (exit-code-and-errors
          (lambda (error-port)
            (parameterize ((current-error-port error-port))
              (main "secret" verb (parse-arguments verb "password")
                    #:config-file #f
                    #:getenv (const #f))))))
       '("share" "revoke")))

(define (grant-listings)
  "Share a secret with two labels, one non-Latin, and return what
listing its grants and the store's grants prints, filtered to that
secret."
  ;; Georgian, pear (mskhali).
  (client-set "listed" (string->utf8 "listed"))
  (client-grant "listed" "მსხალი")
  (client-grant "listed" "db1")
  (match (client-list-grants)
    ((code output errors)
     (list (client-list-grants "listed")
           (list code
                 (filter (lambda (line) (string-prefix? "listed\t" line))
                         (string-split output #\newline))
                 errors)))))

(test-equal "secret grants and store grants list labels, sorted"
  '((0 "db1\nმსხალი\n" "")
    (0 ("listed\tdb1" "listed\tმსხალი") ""))
  (grant-listings))

(test-equal "secret grants fails for a missing secret"
  '(3 "" "No secret named \"missing\".\n")
  (client-list-grants "missing"))

;;; The grant exec command.

(define (enliven-grant name)
  "Grant the label exec access to the secret NAME and return a vow for
the grant, enlivened from the client vat."
  (define sref (grant-sref name "exec"))
  (with-vat client-vat
    (<- client-mycapn 'enliven sref)))

(define (client-fetch-environment variables)
  "Run fetch-environment from the client vat for VARIABLES, an alist from
variable names to secret names.  Return its alist, or the description
of the exception it raises."
  (guard (exception
          ((concierge-error? exception) (describe-exception exception)))
    (fetch-environment client-vat
                       (map (match-lambda
                              ((variable . name)
                               (cons variable (enliven-grant name))))
                            variables)
                       unseal)))

(client-set "exec/token" (string->utf8 "token"))
;; Georgian, apple (vashli).
(client-set "exec/ვაშლი" (string->utf8 "ვაშლი"))
(client-set "exec/nul" #vu8(97 0 98))
;; French, peach (pêche), in Latin-1, which is not valid UTF-8.
(client-set "exec/latin-1" #vu8(112 234 99 104 101))

(test-equal "fetch-environment opens every grant, in order"
  ;; Russian, apple (yabloko), as a variable name.
  '(("TOKEN" . "token") ("яблоко" . "ვაშლი") ("PASSWORD" . "secret"))
  (client-fetch-environment '(("TOKEN" . "exec/token")
                              ("яблоко" . "exec/ვაშლი")
                              ("PASSWORD" . "password"))))

(test-equal "fetch-environment fails if one grant among several fails"
  "Cannot fetch the secret for the variable: THEIRS: Cannot unseal: the \
value is not sealed for this unsealer, or was changed."
  (client-fetch-environment '(("TOKEN" . "exec/token")
                              ("THEIRS" . "theirs"))))

(test-equal "fetch-environment refuses a value with a NUL byte"
  "Cannot put the secret in the environment variable: NUL: it contains \
a NUL byte."
  (client-fetch-environment '(("TOKEN" . "exec/token")
                              ("NUL" . "exec/nul"))))

(test-equal "fetch-environment refuses a value that is not UTF-8"
  "Cannot put the secret in the environment variable: LATIN: it is not \
valid UTF-8."
  (client-fetch-environment '(("LATIN" . "exec/latin-1"))))

(test-equal "exec-environment replaces and adds variables"
  '("HOME=/root" "PATH=/bin" "TOKEN=new" "яблоко=ვაშლი")
  (exec-environment '("TOKEN=old" "HOME=/root" "PATH=/bin")
                    '(("TOKEN" . "new") ("яблоко" . "ვაშლი"))))

(define (split-command . args)
  "Return what split-exec-command returns for ARGS, as a list."
  (receive (options command)
      (split-exec-command args)
    (list options command)))

(test-equal "grant exec's command line is split at its first --"
  '(("concierge" "grant" "exec" "--env=A=x")
    ("env" "--" "-i"))
  (split-command "concierge" "grant" "exec" "--env=A=x" "--" "env" "--" "-i"))

(test-equal "a command line without -- has no command"
  '(("concierge" "grant" "exec" "--env=A=x") ())
  (split-command "concierge" "grant" "exec" "--env=A=x"))

(test-equal "other commands keep their --"
  (list '(("concierge" "secret" "get" "--" "password") ())
        '(("concierge" "exec" "--" "true") ()))
  (list (split-command "concierge" "secret" "get" "--" "password")
        (split-command "concierge" "exec" "--" "true")))

(define (parse-exec-env . arguments)
  "Return the --env option 'concierge grant exec ARGUMENTS...' parses to, or
'(quit (1)) if guile-config rejects it."
  (guard (exception
          ((eq? (exception-kind exception) 'quit)
           (list (exception-kind exception) (exception-args exception))))
    (parameterize ((current-error-port (open-output-string)))
      (option-ref (getopt-config-auto (cons* "concierge" "grant" "exec"
                                             arguments)
                                      %configuration)
                  'env))))

(test-equal "--env is split at the first =, so sturdyrefs keep theirs"
  ;; Russian, apple (yabloko), as a variable name.
  '(("TOKEN" . "ocapn://x.iroh/s/y?addr=1.2.3.4:5&relay=z")
    ("яблоко" . "ocapn://store.fake/s/x"))
  (parse-exec-env "--env=TOKEN=ocapn://x.iroh/s/y?addr=1.2.3.4:5&relay=z"
                  "--env=яблоко=ocapn://store.fake/s/x"))

(test-equal "--env rejects a missing name or grant, and a name given twice"
  (make-list 4 '(quit (1)))
  (list (parse-exec-env "--env=TOKEN")
        (parse-exec-env "--env==ocapn://store.fake/s/x")
        (parse-exec-env "--env=TOKEN=")
        (parse-exec-env "--env=A=ocapn://store.fake/s/x"
                        "--env=A=ocapn://store.fake/s/y")))

(define (run-exec-command arguments command)
  "Run 'concierge grant exec ARGUMENTS... -- COMMAND...' through
parse-options.
Return the exit code and what was printed to stderr."
  (exit-code-and-errors
   (lambda (error-port)
     (parameterize ((current-error-port error-port))
       (parse-options
        (getopt-config-auto (cons* "concierge" "grant" "exec" arguments)
                            %configuration)
        #:command command)))))

(test-equal "exec fails without --env or a program, and for an unknown program"
  '((2 "No grant given: pass --env=VARIABLE=GRANT.\n")
    (2 "No program given: pass -- PROGRAM [ARGUMENT]... last.\n")
    (2 "Cannot run the program: no-such-program: not found in $PATH.\n"))
  (list (run-exec-command '() '("true"))
        (run-exec-command '("--env=A=ocapn://store.fake/s/x") '())
        (run-exec-command '("--env=A=ocapn://store.fake/s/x")
                          '("no-such-program"))))

(test-end "end-to-end")
