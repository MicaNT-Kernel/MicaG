# Legal Notice & Clean-Room Interoperability Statement

### 1. Statement of Interoperability & Clean-Room Provenance
The **MicaG** and **MicaIPC** components developed by **Barrer Software** for the **MicaNT** operating system are designed and implemented solely for the purpose of cross-platform software compatibility and technical interoperability.

This project does not extract, bundle, decompile, redistribute, or depend upon proprietary binaries, closed-source libraries, or copyrighted assets belonging to Google LLC, including but not limited to `GmsCore.apk`, `Phonesky.apk`, Google Services Framework, or associated proprietary shared objects. All runtime implementations, AIDL definitions, message serialization routines, and host bridging layers have been engineered from first principles and publicly available interface specifications.

### 2. Legal Precedent & Safe Harbor
The declaration and clean-room implementation of public Application Programming Interfaces (APIs), function signatures, and service namespace identifiers (such as `com.google.android.gms`) are established as lawful fair use under binding U.S. Supreme Court precedent:

> **_Google LLC v. Oracle America, Inc._, 593 U.S. ___ (2021)**  
> *The Supreme Court held that the clean-room reimplementation of declaring code, API hierarchies, and functional interface methods for the purpose of software interoperability constitutes fair use as a matter of law.*

In strict accordance with this precedent:
* All package hierarchies and interface declarations exist solely to enable third-party Android runtime binaries to bind with local compatibility services without modification.
* All underlying implementing code, scheduling dispatchers, and host communication channels are original works of Barrer Software.

### 3. Hardware Root of Trust & Attestation Integrity
MicaG does not spoof, forge, or distribute unauthorized hardware credentials or device identity fingerprints. System integrity declarations and cryptographic verification tokens are anchored exclusively to genuine host platform security hardware (such as local physical TPM 2.0 endorsement keys and hypervisor-enforced memory states), fulfilling legitimate desktop virtualization standards (`MEETS_VIRTUAL_INTEGRITY`).

### 4. Trademarks & Brand Non-Affiliation
*Android is a trademark of Google LLC.*  
*Google Play is a trademark of Google LLC.*  

Barrer Software, MicaNT, and the MicaG project are completely independent software engineering efforts and are neither affiliated with, authorized by, sponsored by, nor certified by Google LLC.

### 5. Local Developer Interoperability & Non-Circumvention (17 U.S.C. § 1201 DMCA)
MicaG is engineered strictly as a local compatibility and developer testing environment. It is not designed, produced, or marketed for the purpose of circumventing technological measures controlling access to copyrighted works or licensing enforcement systems under 17 U.S.C. § 1201:
* The `IntegrityEngine` defaults all application licensing verdicts to `UNLICENSED`. It does not spoof valid commercial licenses or bypass payment validation mechanisms.
* Application certificate digests are derived cleanly from caller package identities and contain no extracted proprietary hashes or fingerprint databases.
* Any simulated verdicts exist solely to facilitate developer unit testing and client-side AIDL interface contract verification.

### 6. Cloud Verification Scope & Attestation Boundaries
Google Play Integrity operates on a server-to-server verification architecture where client tokens are forwarded to application backends and validated against Google's cloud APIs. MicaG satisfies client-side AIDL contract completion within the local virtualized environment. MicaG does not claim, attempt, or purport to forge Google's cloud private cryptographic signature authorities (`playintegrity.googleapis.com`). Production validation of third-party cloud-enforced integrity requires standard cloud federation or Google-certified hardware.

