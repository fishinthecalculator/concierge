;;; SPDX-License-Identifier: AGPL-3.0-or-later

(define-module (concierge-container)
  #:use-module (guix gexp)
  #:use-module (gnu)
  #:use-module (gnu packages base)
  #:use-module (gnu packages certs)
  #:use-module (gnu services)
  #:use-module (gnu services base)
  #:use-module (gnu services desktop)
  #:use-module (gnu services networking)
  #:use-module (small-guix services spritely)
  #:use-module (concierge))

(define-public concierge-system
  (operating-system
    (bootloader
     ;; Dummy bootloader
     (bootloader-configuration
      (bootloader grub-bootloader)))
    (file-systems
     %base-file-systems)
    (host-name "concierge-system")
    (packages
     (list coreutils concierge.git nss-certs))

    (services
     (append
      (modify-services %base-services
        (delete guix-service-type))
      (list
       (service dhcp-client-service-type)
       (service spritely-libp2p-daemon-service-type))))))
