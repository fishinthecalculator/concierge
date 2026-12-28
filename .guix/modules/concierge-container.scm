;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <therewasa@fishinthecalculator.me>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge-container)
  #:use-module (guix gexp)
  #:use-module (gnu)
  #:use-module (gnu packages base)
  #:use-module (gnu packages nss)
  #:use-module (gnu services)
  #:use-module (gnu services base)
  #:use-module (gnu services networking)
  #:use-module (concierge-services))

(define-public concierge-system
  (operating-system
    (bootloader
     ;; Dummy bootloader
     (bootloader-configuration
      (bootloader grub-bootloader)))
    (file-systems
     %base-file-systems)
    (host-name "concierge-system")
    ;; concierge is not in the profile: its guile-fibers conflicts with
    ;; Shepherd's.  The service refers to it by store path.
    (packages
     (list coreutils nss-certs))

    (services
     (append
      (modify-services %base-services
        (delete guix-service-type))
      (list
       (service dhcpcd-service-type)
       (service concierge-store-service-type
                (concierge-store-configuration
                 (netlayers '(iroh unix-domain-socket)))))))))
